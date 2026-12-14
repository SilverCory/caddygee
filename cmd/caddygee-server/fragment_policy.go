package main

import (
	"slices"

	"caddygee/modules/apigeecompat"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"reflect"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// A tenant's fragment is pasted into the gateway's one site block, so anything
// it can express runs with the gateway's privileges and affects every tenant.
// The fragment policy limits fragments to what the transpiler emits: named
// matchers and route blocks whose handlers come from allowedHandlers, scoped to
// paths and reaching only external upstreams.

// errPolicy marks a fragment rejected by policy. Its message is ours and safe
// to return to the caller.
type errPolicy struct{ reason string }

func (e *errPolicy) Error() string { return "fragment not allowed: " + e.reason }

func policyErr(format string, a ...any) error {
	return &errPolicy{reason: fmt.Sprintf(format, a...)}
}

func isPolicyErr(err error) bool {
	var p *errPolicy
	return errors.As(err, &p)
}

// allowedHandlers are the handler modules a fragment may use.
var allowedHandlers = map[string]bool{
	"subroute":              true,
	"rewrite":               true,
	"reverse_proxy":         true,
	"static_response":       true,
	"error":                 true,
	"headers":               true,
	"flow_state":            true,
	"when":                  true,
	"assign_message":        true,
	"cors":                  true,
	"extract_vars":          true,
	"google_auth":           true,
	"js_callout":            true,
	"kvm":                   true,
	"quota":                 true,
	"raise_fault":           true,
	"service_callout":       true,
	"spike_arrest":          true,
	"verify_api_key":        true,
	"verify_google_idtoken": true,
	"verify_jwt":            true,
}

// reservedPaths are served by the gateway itself and can't be matched by a
// tenant.
var reservedPaths = []string{"/deploy", "/health"}

// checkFragmentSource checks the fragment's tokens before it is adapted, since
// adapting already expands {$VAR} and reads imported files. A fragment may only
// declare named matchers and route blocks, and may not leave its block.
func checkFragmentSource(fragment string) error {
	tokens, err := caddyfile.Tokenize([]byte(fragment), "fragment")
	if err != nil {
		return policyErr("fragment could not be parsed")
	}
	depth, line, prev := 0, -1, ""
	for _, tok := range tokens {
		text := tok.Text
		if strings.Contains(text, "{$") || strings.Contains(text, "{env.") || strings.Contains(text, "{file.") {
			return policyErr("line %d: environment and file placeholders are not allowed", tok.Line)
		}
		lineStart := tok.Line != line || prev == "}"
		line, prev = tok.Line, text
		if lineStart && strings.EqualFold(text, "import") {
			return policyErr("line %d: import is not allowed", tok.Line)
		}
		if depth == 0 && lineStart && text != "}" {
			if !strings.HasPrefix(text, "@") && text != "route" {
				return policyErr("line %d: only named matchers and route blocks are allowed at the top level, found %q", tok.Line, text)
			}
		}
		if lineStart && strings.HasPrefix(strings.ToLower(text), "@"+ownerMatcherPrefix) {
			return policyErr("line %d: matcher names starting with %s are reserved", tok.Line, ownerMatcherPrefix)
		}
		switch text {
		case "{":
			depth++
		case "}":
			depth--
			if depth < 0 {
				return policyErr("line %d: unbalanced closing brace", tok.Line)
			}
		}
	}
	if depth != 0 {
		return policyErr("unbalanced braces")
	}
	return nil
}

// adaptJSON converts a Caddyfile to JSON without provisioning any module.
func adaptJSON(caddyBin, content string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, caddyBin, "adapt", "--config", "-", "--adapter", "caddyfile")
	cmd.Stdin = strings.NewReader(content)
	out, err := cmd.Output()
	if err != nil {
		return nil, errors.New("caddy adapt failed")
	}
	return out, nil
}

// checkFragmentConfig checks the fragment adapted inside an otherwise empty
// site block (fragmentJSON) against the same site block with no fragment
// (baselineJSON). Only the server's routes may differ.
func checkFragmentConfig(fragmentJSON, baselineJSON []byte, up upstreamPolicy) (fragmentClaims, error) {
	var frag, base map[string]any
	if err := json.Unmarshal(fragmentJSON, &frag); err != nil {
		return fragmentClaims{}, policyErr("adapted config is not valid JSON")
	}
	if err := json.Unmarshal(baselineJSON, &base); err != nil {
		return fragmentClaims{}, fmt.Errorf("baseline config: %w", err)
	}
	if strings.Contains(string(fragmentJSON), "{env.") || strings.Contains(string(fragmentJSON), "{file.") {
		return fragmentClaims{}, policyErr("environment and file placeholders are not allowed")
	}

	fragRoutes, err := takeRoutes(frag)
	if err != nil {
		return fragmentClaims{}, err
	}
	if _, err := takeRoutes(base); err != nil {
		return fragmentClaims{}, fmt.Errorf("baseline config: %w", err)
	}
	if !reflect.DeepEqual(frag, base) {
		return fragmentClaims{}, policyErr("fragment changes server or global settings; only routes are allowed")
	}

	var claims fragmentClaims
	for i, r := range fragRoutes {
		route, ok := r.(map[string]any)
		if !ok {
			return fragmentClaims{}, policyErr("route %d is malformed", i)
		}
		c, err := checkTopRouteMatch(i, route["match"])
		if err != nil {
			return fragmentClaims{}, err
		}
		claims.paths = append(claims.paths, c...)
		if err := checkHandlers(route, up); err != nil {
			return fragmentClaims{}, err
		}
		auds, err := checkAudiences(i, route, up)
		if err != nil {
			return fragmentClaims{}, err
		}
		claims.audiences = append(claims.audiences, auds...)
	}
	if len(claims.paths) == 0 {
		return fragmentClaims{}, policyErr("fragment has no routes")
	}
	claims.paths = uniqueClaims(claims.paths)
	claims.audiences = uniqueStrings(claims.audiences)
	return claims, nil
}

// fragmentClaims are what a fragment takes for its project: the path
// prefixes it routes and the ID token audiences it has the gateway mint.
type fragmentClaims struct {
	paths     []pathClaim
	audiences []string
}

// checkAudiences finds the ID token audiences a route uses and checks each
// token can only reach the service it names. google_auth puts the token on
// the request the route proxies, so every upstream in a route that uses it
// must be one of its audiences' hosts.
func checkAudiences(i int, route map[string]any, up upstreamPolicy) ([]string, error) {
	var audiences, authHosts, upstreamHosts []string
	var plainUpstream bool
	var walkErr error
	walkHandlerMaps(route, func(h map[string]any) {
		if walkErr != nil {
			return
		}
		switch h["handler"] {
		case "google_auth", "service_callout":
			raw, _ := h["audience"].(string)
			if raw == "" {
				return
			}
			origin, err := apigeecompat.AudienceOrigin(raw)
			if err != nil {
				walkErr = policyErr("route %d: %v", i, err)
				return
			}
			audiences = append(audiences, origin)
			if h["handler"] == "google_auth" {
				authHosts = append(authHosts, hostOf(origin))
			} else if target, _ := h["target_url"].(string); !strings.EqualFold(hostOf(target), hostOf(origin)) {
				walkErr = policyErr("route %d: service_callout audience %s names a different host from its target", i, origin)
			}
		case "reverse_proxy":
			t, _ := h["transport"].(map[string]any)
			if t == nil || t["tls"] == nil {
				plainUpstream = true
			}
			ups, _ := h["upstreams"].([]any)
			for _, u := range ups {
				dial, _ := u.(map[string]any)["dial"].(string)
				host := dial
				if hh, _, err := net.SplitHostPort(dial); err == nil {
					host = hh
				}
				upstreamHosts = append(upstreamHosts, strings.ToLower(host))
			}
		}
	})
	if walkErr != nil {
		return nil, walkErr
	}
	if len(authHosts) == 0 {
		return audiences, nil
	}
	if plainUpstream && !up.allowLoopback {
		return nil, policyErr("route %d: google_auth sends an ID token, so its upstreams must use https", i)
	}
	for _, h := range upstreamHosts {
		if !slices.Contains(authHosts, h) {
			return nil, policyErr("route %d: upstream %s isn't the host of any google_auth audience in the route, so it would receive a token for another service", i, h)
		}
	}
	return audiences, nil
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func walkHandlerMaps(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["handler"]; ok {
			fn(x)
		}
		for _, c := range x {
			walkHandlerMaps(c, fn)
		}
	case []any:
		for _, c := range x {
			walkHandlerMaps(c, fn)
		}
	}
}

func uniqueStrings(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}

// takeRoutes removes and returns the routes of the config's only HTTP server.
func takeRoutes(cfg map[string]any) ([]any, error) {
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	if len(servers) != 1 {
		return nil, policyErr("fragment adds a server or site block")
	}
	for _, s := range servers {
		srv, _ := s.(map[string]any)
		routes, _ := srv["routes"].([]any)
		delete(srv, "routes")
		return routes, nil
	}
	return nil, nil
}

// checkTopRouteMatch requires every top-level route to match specific paths,
// so it can't run for other tenants' requests or the gateway's own routes.
func checkTopRouteMatch(i int, match any) ([]pathClaim, error) {
	sets, _ := match.([]any)
	if len(sets) == 0 {
		return nil, policyErr("route %d has no path matcher and would run for every request", i)
	}
	var claims []pathClaim
	for _, s := range sets {
		set, _ := s.(map[string]any)
		paths, _ := set["path"].([]any)
		if len(paths) == 0 {
			return nil, policyErr("route %d has no path matcher and would run for every request", i)
		}
		for _, p := range paths {
			c, err := checkRoutePath(i, fmt.Sprint(p))
			if err != nil {
				return nil, err
			}
			claims = append(claims, c)
		}
	}
	return claims, nil
}

func checkRoutePath(i int, p string) (pathClaim, error) {
	if strings.ContainsAny(p, "{}") {
		return pathClaim{}, policyErr("route %d: placeholders are not allowed in paths", i)
	}
	c, ok := claimOf(p)
	if !ok {
		return pathClaim{}, policyErr("route %d: path %q must be a fixed prefix of letters, digits and ._~- segments, optionally ending in / or * or /*", i, p)
	}
	for _, r := range reservedPaths {
		if c.overlaps(pathClaim{prefix: r}) {
			return pathClaim{}, policyErr("route %d: path %q overlaps the gateway's %s", i, p, r)
		}
	}
	return c, nil
}

// checkHandlers walks every handler in v, including nested routes, and checks
// each one.
func checkHandlers(v any, up upstreamPolicy) error {
	switch x := v.(type) {
	case map[string]any:
		if name, ok := x["handler"].(string); ok {
			if err := checkHandler(name, x, up); err != nil {
				return err
			}
		}
		for _, c := range x {
			if err := checkHandlers(c, up); err != nil {
				return err
			}
		}
	case []any:
		for _, c := range x {
			if err := checkHandlers(c, up); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkHandler(name string, h map[string]any, up upstreamPolicy) error {
	if !allowedHandlers[name] {
		return policyErr("handler %q is not allowed", name)
	}
	switch name {
	case "reverse_proxy":
		if h["dynamic_upstreams"] != nil {
			return policyErr("reverse_proxy: dynamic upstreams are not allowed")
		}
		if t, _ := h["transport"].(map[string]any); t != nil && t["protocol"] != "http" {
			return policyErr("reverse_proxy: only the http transport is allowed")
		}
		ups, _ := h["upstreams"].([]any)
		for _, u := range ups {
			dial, _ := u.(map[string]any)["dial"].(string)
			if err := up.check(dial); err != nil {
				return err
			}
		}
	case "kvm", "quota", "verify_api_key":
		if h["collection"] != nil {
			return policyErr("%s: collection can't be set; each policy uses the gateway's own collection", name)
		}
	case "service_callout":
		if err := checkURL("service_callout target_url", h["target_url"], up); err != nil {
			return err
		}
	case "verify_jwt":
		if h["jwks_uri"] != nil {
			if err := checkURL("verify_jwt jwks_uri", h["jwks_uri"], up); err != nil {
				return err
			}
		}
	case "js_callout":
		if h["lib_dir"] != nil {
			return policyErr("js_callout: lib_dir is not allowed")
		}
	case "verify_google_idtoken":
		// The caller's token has the gateway's audience, so forwarding it would
		// let the tenant's upstream replay it elsewhere on the gateway (AUTH-11).
		if h["forward_token"] == true {
			return policyErr("verify_google_idtoken: forward_token is not allowed")
		}
	}
	return nil
}

func checkURL(what string, v any, up upstreamPolicy) error {
	raw, _ := v.(string)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return policyErr("%s must be an absolute http(s) URL", what)
	}
	if err := up.check(u.Host); err != nil {
		return policyErr("%s: %s", what, err.(*errPolicy).reason)
	}
	return nil
}

// checkUpstream rejects upstreams on the gateway itself or its private
// network: loopback (the admin API and deploy server), link-local (the
// metadata server), private and unspecified addresses, Unix sockets, internal
// names, and placeholders that could choose the address per request.
// Hostnames are resolved and checked too. A name that later resolves
// somewhere else (DNS rebinding) isn't caught here.
func (up upstreamPolicy) check(dial string) error {
	if dial == "" {
		return policyErr("upstream has no address")
	}
	if strings.ContainsAny(dial, "{}") {
		return policyErr("upstream %q: placeholders are not allowed in upstream addresses", dial)
	}
	if strings.HasPrefix(dial, "unix/") || strings.HasPrefix(dial, "unix+h2c/") {
		return policyErr("upstream %q: Unix sockets are not allowed", dial)
	}
	host, port := dial, ""
	if h, p, err := net.SplitHostPort(dial); err == nil {
		host, port = h, p
	}
	host = strings.TrimSuffix(strings.Trim(strings.ToLower(host), "[]"), ".")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") ||
		host == "metadata" || strings.HasSuffix(host, ".internal") {
		return policyErr("upstream %q is internal to the gateway", dial)
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() && up.allowLoopback && port != "" && !up.reservedPorts[port] {
			return nil
		}
		if internalIP(ip) {
			return policyErr("upstream %q is internal to the gateway", dial)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if internalIP(a.IP) {
			return policyErr("upstream %q resolves to an internal address", dial)
		}
	}
	return nil
}

func internalIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast()
}

// checkFragment applies the fragment policy. Results are cached by content,
// because sync re-checks every stored fragment whenever the bucket changes.
func (s *deployServer) checkFragment(fragment string) (fragmentClaims, error) {
	key := hashOf(fragment)
	s.policyMu.Lock()
	if r, ok := s.policyCache[key]; ok {
		s.policyMu.Unlock()
		return r.claims, r.err
	}
	s.policyMu.Unlock()

	claims, err := s.evaluateFragment(fragment)
	if err != nil && !isPolicyErr(err) {
		return fragmentClaims{}, err
	}
	s.policyMu.Lock()
	if s.policyCache == nil {
		s.policyCache = map[string]policyResult{}
	}
	s.policyCache[key] = policyResult{claims: claims, err: err}
	s.policyMu.Unlock()
	return claims, err
}

type policyResult struct {
	claims fragmentClaims
	err    error
}

func (s *deployServer) evaluateFragment(fragment string) (fragmentClaims, error) {
	if err := checkFragmentSource(fragment); err != nil {
		return fragmentClaims{}, err
	}
	base, err := adaptJSON(s.caddy(), fmt.Sprintf("%s {\n}\n", s.listenAddr))
	if err != nil {
		return fragmentClaims{}, fmt.Errorf("adapting the empty site block: %w", err)
	}
	frag, err := adaptJSON(s.caddy(), fmt.Sprintf("%s {\n%s\n}\n", s.listenAddr, fragment))
	if err != nil {
		return fragmentClaims{}, policyErr("fragment is not a valid Caddyfile")
	}
	return checkFragmentConfig(frag, base, s.upstreams)
}

// upstreamPolicy decides which upstream addresses a fragment may use.
type upstreamPolicy struct {
	// allowLoopback permits loopback IP addresses, except reservedPorts. Only
	// the integration tests set it (CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS),
	// because their upstreams run on 127.0.0.1.
	allowLoopback bool
	reservedPorts map[string]bool
}
