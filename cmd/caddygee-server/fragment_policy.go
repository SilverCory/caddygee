package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"

	"caddygee/internal/dialguard"
	"caddygee/internal/idtokenbind"
	"caddygee/modules/apigeecompat"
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

// adaptJSON converts a Caddyfile to JSON without provisioning any module. An
// error wrapping errCaddyIncomplete means caddy gave no verdict.
func adaptJSON(caddyBin, content string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), caddyTimeout)
	defer cancel()
	out, _, err := runCaddy(ctx, caddyBin, content, "adapt", "--config", "-", "--adapter", "caddyfile")
	if errors.Is(err, errCaddyIncomplete) {
		return nil, err
	}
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
		if err := checkRouteMatchers(i, route); err != nil {
			return fragmentClaims{}, err
		}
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

// checkAudiences finds the ID token audiences a route uses, normalised by
// AudienceOrigin. The guarded transport sends a google_auth token only to its
// audience's host over verified https, whatever route proxies the request;
// this check rejects routes that would have that request refused, with a
// clearer error at deploy time.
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
			} else if target, _ := h["target_url"].(string); hostOf(target) == "" || hostOf(target) != hostOf(origin) {
				walkErr = policyErr("route %d: service_callout audience %s names a different host from its target", i, origin)
			}
		case "reverse_proxy":
			t, _ := h["transport"].(map[string]any)
			if t == nil || t["tls"] == nil {
				plainUpstream = true
			}
			// The certificate is checked against server_name, so it must name
			// the audience's host too.
			if tls, _ := t["tls"].(map[string]any); tls != nil {
				if sn, _ := tls["server_name"].(string); sn != "" {
					h, _ := idtokenbind.NormalizeHost(sn)
					upstreamHosts = append(upstreamHosts, h)
				}
			}
			ups, _ := h["upstreams"].([]any)
			for _, u := range ups {
				dial, _ := u.(map[string]any)["dial"].(string)
				host := dial
				if hh, _, err := net.SplitHostPort(dial); err == nil {
					host = hh
				}
				h, _ := idtokenbind.NormalizeHost(host)
				upstreamHosts = append(upstreamHosts, h)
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
	h, _ := idtokenbind.NormalizeHost(u.Hostname())
	return h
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
		if err := checkReverseProxy(h, up); err != nil {
			return err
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
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return policyErr("%s must be an absolute http(s) URL", what)
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	if err := up.check(net.JoinHostPort(u.Hostname(), port)); err != nil {
		return policyErr("%s: %s", what, err.(*errPolicy).reason)
	}
	return nil
}

// Keys a fragment's reverse_proxy may set. Anything that picks another
// address to connect to (health checks, forward proxies, resolvers, dynamic
// upstreams, local_address) or another protocol is left out.
var (
	reverseProxyKeys = keySet("handler", "upstreams", "transport", "headers", "flush_interval")
	transportKeys    = keySet("protocol", "tls", "dial_timeout", "dial_fallback_delay", "response_header_timeout",
		"expect_continue_timeout", "keep_alive", "compression", "max_conns_per_host", "versions",
		"max_response_header_size", "read_buffer_size", "write_buffer_size")
	transportTLSKeys = keySet("server_name", "handshake_timeout")
	keepAliveKeys    = keySet("enabled", "probe_interval", "max_idle_conns", "max_idle_conns_per_host", "idle_timeout")
)

func keySet(keys ...string) map[string]bool {
	m := map[string]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
}

func unknownKey(m map[string]any, allowed map[string]bool) string {
	for k := range m {
		if !allowed[k] {
			return k
		}
	}
	return ""
}

func checkReverseProxy(h map[string]any, up upstreamPolicy) error {
	if k := unknownKey(h, reverseProxyKeys); k != "" {
		return policyErr("reverse_proxy: %s is not allowed", k)
	}
	if t, ok := h["transport"]; ok {
		if err := checkTransport(t); err != nil {
			return err
		}
	}
	ups, _ := h["upstreams"].([]any)
	if len(ups) == 0 {
		return policyErr("reverse_proxy: an upstream address is required")
	}
	for _, u := range ups {
		um, _ := u.(map[string]any)
		if k := unknownKey(um, keySet("dial")); k != "" {
			return policyErr("reverse_proxy: upstream %s is not allowed", k)
		}
		dial, _ := um["dial"].(string)
		if err := up.check(dial); err != nil {
			return err
		}
	}
	return nil
}

func checkTransport(v any) error {
	t, ok := v.(map[string]any)
	if !ok || t["protocol"] != "http" {
		return policyErr("reverse_proxy: only the http transport is allowed")
	}
	if k := unknownKey(t, transportKeys); k != "" {
		return policyErr("reverse_proxy: transport option %s is not allowed", k)
	}
	if tls, ok := t["tls"]; ok {
		tm, ok := tls.(map[string]any)
		if !ok {
			return policyErr("reverse_proxy: malformed tls options")
		}
		if k := unknownKey(tm, transportTLSKeys); k != "" {
			return policyErr("reverse_proxy: tls option %s is not allowed", k)
		}
		if sn, _ := tm["server_name"].(string); strings.ContainsAny(sn, "{}") {
			return policyErr("reverse_proxy: placeholders are not allowed in the TLS server name")
		}
	}
	if ka, ok := t["keep_alive"]; ok {
		km, ok := ka.(map[string]any)
		if !ok || unknownKey(km, keepAliveKeys) != "" {
			return policyErr("reverse_proxy: keep_alive option is not allowed")
		}
	}
	if vs, ok := t["versions"]; ok {
		if err := checkStringList(vs, func(s string) bool { return s == "1.1" || s == "2" }); err != nil {
			return policyErr("reverse_proxy: only HTTP versions 1.1 and 2 are allowed")
		}
	}
	return nil
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// check accepts host:port with an external IP address or a DNS name. It
// doesn't resolve names: the gateway's dial guard checks the address Caddy
// connects to, so a name that resolves to an internal address later still
// can't reach it. Rejecting names here gives a clearer error.
func (up upstreamPolicy) check(dial string) error {
	if dial == "" {
		return policyErr("upstream has no address")
	}
	if strings.ContainsAny(dial, "{}") {
		return policyErr("upstream %q: placeholders are not allowed in upstream addresses", dial)
	}
	if strings.Contains(dial, "/") {
		return policyErr("upstream %q: network types such as unix/ or tcp/ are not allowed", dial)
	}
	host, port, err := net.SplitHostPort(dial)
	if n, perr := strconv.Atoi(port); err != nil || perr != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return policyErr("upstream %q must be host:port", dial)
	}
	host = strings.ToLower(host)
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return policyErr("upstream %q is internal to the gateway", dial)
		}
		if up.allowLoopback && ip.Unmap().IsLoopback() && !up.reservedPorts[port] {
			return nil
		}
		if dialguard.Internal(ip) {
			return policyErr("upstream %q is internal to the gateway", dial)
		}
		return nil
	}
	name := strings.TrimSuffix(host, ".")
	labels := strings.Split(name, ".")
	if len(name) > 253 || len(labels) < 2 {
		return policyErr("upstream %q must be a fully qualified host name or an IP address", dial)
	}
	for _, l := range labels {
		if !dnsLabel.MatchString(l) {
			return policyErr("upstream %q has an invalid host name", dial)
		}
	}
	// A numeric last label would be read as an IPv4 address in some form.
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return policyErr("upstream %q has an invalid host name", dial)
	}
	last := labels[len(labels)-1]
	if last == "localhost" || last == "internal" || last == "local" {
		return policyErr("upstream %q is internal to the gateway", dial)
	}
	return nil
}

// internalIP reports whether the dial guard refuses ip.
func internalIP(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	return !ok || dialguard.Internal(a)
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
	if err := checkFragmentSize(fragment); err != nil {
		return fragmentClaims{}, err
	}
	if err := checkFragmentSource(fragment); err != nil {
		return fragmentClaims{}, err
	}
	base, err := s.baselineJSON()
	if err != nil {
		return fragmentClaims{}, fmt.Errorf("adapting the empty site block: %w", err)
	}
	frag, err := adaptJSON(s.caddy(), fmt.Sprintf("%s {\n%s\n}\n", s.listenAddr, fragment))
	if errors.Is(err, errCaddyIncomplete) {
		return fragmentClaims{}, fmt.Errorf("adapting the fragment: %w", err)
	}
	if err != nil {
		return fragmentClaims{}, policyErr("fragment is not a valid Caddyfile")
	}
	if err := checkUpstreamCount(frag); err != nil {
		return fragmentClaims{}, err
	}
	claims, err := checkFragmentConfig(frag, base, s.upstreams)
	if err != nil {
		return fragmentClaims{}, err
	}
	for _, a := range claims.audiences {
		if idtokenbind.CheckNotReserved(a, s.audience) != nil {
			return fragmentClaims{}, policyErr("ID token audience %s is the gateway's own and can't be used by a proxy", a)
		}
	}
	return claims, nil
}

// upstreamPolicy decides which upstream addresses a fragment may use.
type upstreamPolicy struct {
	// allowLoopback permits loopback IP addresses, except reservedPorts. Only
	// the integration tests set it (CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS),
	// because their upstreams run on 127.0.0.1.
	allowLoopback bool
	reservedPorts map[string]bool
}

var errMalformed = errors.New("malformed or not allowed value")

func checkStringList(v any, ok func(string) bool) error {
	list, isList := v.([]any)
	if !isList || len(list) == 0 {
		return errMalformed
	}
	for _, x := range list {
		s, isStr := x.(string)
		if !isStr || !ok(s) {
			return errMalformed
		}
	}
	return nil
}
