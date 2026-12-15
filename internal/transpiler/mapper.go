// Package transpiler converts a parsed Apigee bundle into a Caddy configuration.
package transpiler

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"caddygee/internal/apigee"
	"caddygee/internal/condition"
)

// Options controls how the transpiler generates output.
type Options struct {
	// ListenAddress is the address Caddy will bind to (e.g. ":443", ":2015").
	ListenAddress string
	// Format is "json" or "caddyfile".
	Format string
	// Fragment omits the outer server block, emitting only named matchers and
	// handle blocks. Used when producing a fragment for the deploy endpoint.
	Fragment bool
	// CloudRun prepends the standard Cloud Run global options block and server-level
	// directives (admin, auto_https off, trusted_proxies, structured logging, /health).
	CloudRun bool
	// TrustedProxies is the list of CIDR ranges passed to `trusted_proxies static`
	// in the global options block. Only used when CloudRun is true. When empty,
	// defaults to the Google Cloud load-balancer ranges (130.211.0.0/22 35.191.0.0/16).
	TrustedProxies []string
	// AdminAddress is the Caddy admin API address (e.g. "localhost:2019").
	// Only used when CloudRun is true. When empty, defaults to "localhost:2019".
	AdminAddress string
	// DeployAddress is where Caddy forwards /deploy: the deploy server.
	// Only used when CloudRun is true. When empty, defaults to "127.0.0.1:9090".
	DeployAddress string
	// MatcherPrefix is prepended to all named matcher identifiers to avoid
	// collisions when multiple bundles are merged into a single Caddyfile.
	// When empty, no prefix is added.
	MatcherPrefix string
	// LogLevel overrides the Caddy log level in the global options block.
	// Only used when CloudRun is true. When empty, defaults to "INFO".
	// Use "DEBUG" to capture per-request debug log lines from apigeecompat modules.
	LogLevel string
	// FirestoreProjectID, when set, adds a firestore_app block to the global
	// options so apigeecompat modules (verify_api_key, quota, kvm) get a
	// Firestore client. Only used when CloudRun is true. Must be a bare GCP
	// project ID; anything else is ignored.
	FirestoreProjectID string
	// FirestoreDatabaseID sets database_id in the firestore_app block. Empty or
	// invalid means "(default)".
	FirestoreDatabaseID string
	// SkipPolicies names policies whose type the gateway can't run and that
	// the bundle author has chosen to drop. Security policy types can't be
	// skipped.
	SkipPolicies []string
	// Starting makes /health answer 503, for the config an instance serves
	// before its fragments are checked, so readiness checks wait for the full one.
	Starting bool
}

// CaddyConfig is the top-level internal model for a Caddy configuration.
// It maps directly to the Caddy JSON admin API envelope.
type CaddyConfig struct {
	Servers map[string]*Server
	// Skipped lists the policies dropped with Options.SkipPolicies.
	Skipped []string
}

// Server represents a single Caddy HTTP server (listen address + routes).
type Server struct {
	Listen []string
	Routes []*Route
}

// Route is a Caddy route: a set of matchers and an ordered list of handlers.
type Route struct {
	// MatcherName is the @name used in Caddyfile output. Empty = match all.
	MatcherName string
	// Matcher holds the translated condition. Nil = match all.
	Matcher *condition.CaddyMatcher
	// Handlers is the ordered list of middleware + terminal handler.
	Handlers []Handler
}

// Handler is a single entry in a route's handler chain.
type Handler interface {
	handlerTag()
	// ModuleID returns the Caddy module identifier, e.g. "http.handlers.reverse_proxy".
	ModuleID() string
}

// FlowStateHandler injects the Apigee flow state into request context.
// It must be the first handler in every route. BasePath is the endpoint's base
// path, which conditions remove from the request path for proxy.pathsuffix.
type FlowStateHandler struct {
	BasePath string
}

func (FlowStateHandler) handlerTag()      {}
func (FlowStateHandler) ModuleID() string { return "http.handlers.flow_state" }

// PolicyHandler invokes one of the custom apigeecompat Caddy modules.
type PolicyHandler struct {
	Module     string          // e.g. "http.handlers.assign_message"
	PolicyName string          // original Apigee policy name (for docs/comments)
	Config     json.RawMessage // module-specific JSON config
}

func (PolicyHandler) handlerTag()        {}
func (p PolicyHandler) ModuleID() string { return p.Module }

// ReverseProxyHandler is the terminal reverse_proxy directive.
type ReverseProxyHandler struct {
	Upstream string // e.g. "https://backend-service.internal:8080"
}

func (ReverseProxyHandler) handlerTag()      {}
func (ReverseProxyHandler) ModuleID() string { return "http.handlers.reverse_proxy" }

// GoogleAuthHandler fetches a Google OIDC ID Token for Audience and sends it
// as a Bearer token in Header (Authorization when empty) to the upstream.
type GoogleAuthHandler struct {
	Audience string
	Header   string
}

func (GoogleAuthHandler) handlerTag()      {}
func (GoogleAuthHandler) ModuleID() string { return "http.handlers.google_auth" }

// StaticResponseHandler returns a fixed response (used for error flows).
type StaticResponseHandler struct {
	StatusCode int
	Body       string
}

func (StaticResponseHandler) handlerTag()      {}
func (StaticResponseHandler) ModuleID() string { return "http.handlers.static_response" }

// RewriteHandler strips a URI prefix before forwarding to the upstream.
// Equivalent to Caddy's `rewrite` directive.
type RewriteHandler struct {
	StripPathPrefix string
}

func (RewriteHandler) handlerTag()      {}
func (RewriteHandler) ModuleID() string { return "http.handlers.rewrite" }

// ConditionalHandler wraps another handler and only invokes it when the
// Apigee condition expression evaluates to true at runtime.
type ConditionalHandler struct {
	Condition string  // raw Apigee condition expression
	Inner     Handler // the wrapped handler
}

func (ConditionalHandler) handlerTag()      {}
func (ConditionalHandler) ModuleID() string { return "http.handlers.when" }

// SubrouteHandler runs the first of Routes that matches. Routes must not
// start with a FlowStateHandler, which would reset the flow variables.
type SubrouteHandler struct {
	Routes []*Route
}

func (SubrouteHandler) handlerTag()      {}
func (SubrouteHandler) ModuleID() string { return "http.handlers.subroute" }

// Transpile converts an Apigee bundle into a CaddyConfig using the given options.
// It fails when any part of the bundle can't be translated exactly: a policy
// the gateway can't run, a Step naming no policy, a condition it can't
// express, or a value that isn't safe to write into the config.
func Transpile(bundle *apigee.Bundle, opts Options) (*CaddyConfig, error) {
	if opts.ListenAddress == "" {
		opts.ListenAddress = ":443"
	}
	mc, err := newMapCtx(bundle, opts)
	if err != nil {
		return nil, err
	}

	cfg := &CaddyConfig{
		Servers: make(map[string]*Server),
	}

	// H4: Merge all ProxyEndpoints into a single server so they share the same
	// listen address. Routes from each endpoint are collected in order with their
	// respective base-path prefixes applied inside mapProxyEndpointRoutes.
	if len(bundle.ProxyEndpoints) > 0 {
		srv0 := &Server{Listen: []string{opts.ListenAddress}}
		for _, ep := range bundle.ProxyEndpoints {
			routes, err := mapProxyEndpointRoutes(ep, mc)
			if err != nil {
				return nil, fmt.Errorf("proxy endpoint %q: %w", ep.Name, err)
			}
			srv0.Routes = append(srv0.Routes, routes...)
		}
		cfg.Servers["srv0"] = srv0
	}
	if err := mc.err(); err != nil {
		return nil, err
	}
	cfg.Skipped = mc.skippedNames()
	return cfg, nil
}

// basePathPattern allows only unreserved characters, so a base path can't
// carry a Caddy wildcard, placeholder or escape.
var basePathPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)*/?$`)

// endpointBasePath validates a BasePath and returns it without a trailing
// slash; "/" and "" become "".
func endpointBasePath(raw string) (string, error) {
	bp := strings.TrimSpace(raw)
	if !basePathPattern.MatchString(bp) {
		return "", fmt.Errorf("base path %q may only contain letters, digits and ._~- in each segment", raw)
	}
	for _, seg := range strings.Split(bp, "/") {
		if seg == "." || seg == ".." {
			return "", fmt.Errorf("base path %q has a . or .. segment", raw)
		}
	}
	return strings.TrimSuffix(bp, "/"), nil
}

// mapProxyEndpointRoutes translates one ProxyEndpoint into a single route
// matched on its base path. Inside it, in order: PreFlow request steps, then
// the first matching flow, or the PostFlow fallback when no flow matches.
// Caddy sorts top-level routes by matcher, so separate PreFlow and flow routes
// would run in the wrong order, and an unmatched PreFlow route would apply to
// every proxy on the gateway. Each flow route carries the rest of Apigee's
// request order itself (see targetHandlers), since a flow-matched request
// never reaches the fallback.
func mapProxyEndpointRoutes(ep apigee.ProxyEndpoint, mc *mapCtx) ([]*Route, error) {
	targets, err := resolveTargetForEndpoint(ep, mc.bundle)
	if err != nil {
		return nil, err
	}
	for _, t := range targets {
		if t.NoRoute {
			continue
		}
		if err := validUpstreamURL(t.URL); err != nil {
			return nil, fmt.Errorf("target URL: %w", err)
		}
	}

	base, err := endpointBasePath(ep.HTTPProxyConnection.BasePath)
	if err != nil {
		return nil, err
	}

	matcherPrefix := mc.opts.MatcherPrefix
	if matcherPrefix == "" && base != "" {
		matcherPrefix = sanitizeName(strings.TrimPrefix(base, "/"))
	}

	endpoint := &Route{Handlers: []Handler{FlowStateHandler{BasePath: base}}}
	if base != "" {
		endpoint.MatcherName = "endpoint_" + sanitizeName(ep.Name)
		if matcherPrefix != "" {
			endpoint.MatcherName = matcherPrefix + "__" + endpoint.MatcherName
		}
		endpoint.Matcher = &condition.CaddyMatcher{Paths: []string{base, base + "/*"}}
	}

	endpoint.Handlers = append(endpoint.Handlers, mc.steps(ep.PreFlow.Request.Steps, "request")...)
	preResp := mc.steps(ep.PreFlow.Response.Steps, "response")
	postReq := mc.steps(ep.PostFlow.Request.Steps, "request")
	postResp := mc.steps(ep.PostFlow.Response.Steps, "response")

	var flows []*Route
	names := mc.matcherNames
	names[endpoint.MatcherName] = true
	for i, flow := range ep.Flows {
		route, err := mapFlow(flow, mc, base)
		if err != nil {
			return nil, fmt.Errorf("flow %q: %w", flow.Name, err)
		}
		route.MatcherName = uniqueMatcherName(flow.Name, matcherPrefix, i, names)
		route.Handlers = append(route.Handlers, postReq...)
		resp := concatHandlers(preResp, mc.steps(flow.Response.Steps, "response"), postResp)
		th, err := mc.targetHandlers(targets, resp)
		if err != nil {
			return nil, err
		}
		route.Handlers = append(route.Handlers, th...)
		if base != "" {
			// Apigee passes only the path suffix to the backend.
			route.Handlers = append([]Handler{RewriteHandler{StripPathPrefix: base}}, route.Handlers...)
		}
		flows = append(flows, route)
	}

	// Requests no flow handles run the PostFlow steps and go to the target.
	// Apigee sends them to the target even without a PostFlow, but adding that
	// would expose paths the flows don't route today, so it only happens when
	// there is a PostFlow request step or no flow at all.
	fallback := &Route{}
	if base != "" {
		fallback.Handlers = append(fallback.Handlers, RewriteHandler{StripPathPrefix: base})
	}
	fallback.Handlers = append(fallback.Handlers, postReq...)
	th, err := mc.targetHandlers(targets, concatHandlers(preResp, postResp))
	if err != nil {
		return nil, err
	}
	fallback.Handlers = append(fallback.Handlers, th...)
	switch {
	case len(ep.PostFlow.Request.Steps) > 0 || (len(ep.Flows) == 0 && hasTerminal(fallback.Handlers)):
		flows = append(flows, fallback)
	case len(ep.Flows) == 0 && len(ep.PreFlow.Response.Steps)+len(ep.PostFlow.Response.Steps) > 0:
		return nil, errors.New("PreFlow/PostFlow response steps can't run: the endpoint has no flow and no target")
	}

	if len(flows) > 0 {
		endpoint.Handlers = append(endpoint.Handlers, SubrouteHandler{Routes: flows})
	}
	if len(endpoint.Handlers) == 1 {
		return nil, nil
	}
	// A request no flow handles must end here. Otherwise Caddy carries on to
	// the next route in the shared site block, which may be another tenant's.
	endpoint.Handlers = append(endpoint.Handlers, StaticResponseHandler{StatusCode: 404})
	routes := []*Route{endpoint}
	setVerifyAPIKeyBasePath(routes, ep.HTTPProxyConnection.BasePath)
	return routes, nil
}

func concatHandlers(lists ...[]Handler) []Handler {
	var out []Handler
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

// targetHandlers returns what runs after the ProxyEndpoint request steps, in
// Apigee's order: for the target the RouteRules select, its PreFlow request
// steps, its first matching flow's request steps, its PostFlow request steps,
// then the response steps and the upstream. proxyResp are the ProxyEndpoint
// response steps in the order Apigee runs them.
//
// Response steps are wrappers that act once the handlers after them return,
// so the last to run in Apigee must come first in the chain: they are placed
// in reverse, after every request step and just before the upstream, so a
// request-phase fault skips them as it does in Apigee.
func (mc *mapCtx) targetHandlers(targets []conditionalTarget, proxyResp []Handler) ([]Handler, error) {
	if len(targets) == 0 {
		return reverseHandlers(proxyResp), nil
	}
	var out []Handler
	for _, t := range targets {
		if t.NoRoute {
			// Apigee runs the ProxyEndpoint response steps and answers 200
			// without calling any backend.
			chain := append(reverseHandlers(proxyResp), StaticResponseHandler{StatusCode: 200})
			if strings.TrimSpace(t.Condition) == "" {
				out = append(out, chain...)
			} else {
				out = append(out, ConditionalHandler{Condition: normaliseCondition(t.Condition), Inner: SubrouteHandler{Routes: []*Route{{Handlers: chain}}}})
			}
			continue
		}
		te := t.Endpoint
		preResp := mc.steps(te.PreFlow.Response.Steps, "response")
		postReq := mc.steps(te.PostFlow.Request.Steps, "request")
		postResp := mc.steps(te.PostFlow.Response.Steps, "response")
		tail := func(flowResp []Handler) []Handler {
			hs := append([]Handler(nil), postReq...)
			hs = append(hs, reverseHandlers(concatHandlers(preResp, flowResp, postResp, proxyResp))...)
			return append(hs, upstreamHandlers(t)...)
		}

		chain := mc.steps(te.PreFlow.Request.Steps, "request")
		matchesAll := false
		for _, f := range te.Flows {
			cond, err := targetFlowCondition(f)
			if err != nil {
				return nil, fmt.Errorf("target endpoint %q flow %q: %w", te.Name, f.Name, err)
			}
			hs := append(mc.steps(f.Request.Steps, "request"), tail(mc.steps(f.Response.Steps, "response"))...)
			if cond == "" {
				chain = append(chain, hs...)
				matchesAll = true
				break
			}
			// Each branch ends at the upstream, so only the first matching
			// flow runs, as in Apigee.
			chain = append(chain, ConditionalHandler{Condition: cond, Inner: groupHandlers(hs)})
		}
		if !matchesAll {
			chain = append(chain, tail(nil)...)
		}

		switch {
		case t.Condition == "":
			out = append(out, chain...)
		case onlyUpstream(chain):
			for _, h := range chain {
				out = append(out, ConditionalHandler{Condition: normaliseCondition(t.Condition), Inner: h})
			}
		default:
			out = append(out, ConditionalHandler{Condition: normaliseCondition(t.Condition), Inner: groupHandlers(chain)})
		}
	}
	return out, nil
}

// targetFlowCondition checks a TargetEndpoint flow's condition parses. The
// when handler evaluates it at runtime, after the steps before it have run,
// as Apigee does.
func targetFlowCondition(f apigee.Flow) (string, error) {
	if strings.TrimSpace(f.Condition) == "" {
		return "", nil
	}
	cond := normaliseCondition(f.Condition)
	if _, err := condition.Parse(cond); err != nil {
		return "", fmt.Errorf("condition %q can't be parsed: %v", cond, err)
	}
	return cond, nil
}

func upstreamHandlers(t conditionalTarget) []Handler {
	if t.Audience != "" {
		return []Handler{GoogleAuthHandler{Audience: t.Audience, Header: t.AuthHeader}, ReverseProxyHandler{Upstream: t.URL}}
	}
	return []Handler{ReverseProxyHandler{Upstream: t.URL}}
}

func onlyUpstream(hs []Handler) bool {
	for _, h := range hs {
		switch h.(type) {
		case GoogleAuthHandler, ReverseProxyHandler:
		default:
			return false
		}
	}
	return true
}

// groupHandlers makes hs one handler, so a when condition covers all of them
// and is evaluated once.
func groupHandlers(hs []Handler) Handler {
	if len(hs) == 1 {
		return hs[0]
	}
	return SubrouteHandler{Routes: []*Route{{Handlers: hs}}}
}

func reverseHandlers(hs []Handler) []Handler {
	out := make([]Handler, len(hs))
	for i, h := range hs {
		out[len(hs)-1-i] = h
	}
	return out
}

// uniqueMatcherName names a flow's matcher. A name with no letters or digits
// falls back to its position, and a clash gets a numeric suffix, so two flows
// never share one matcher.
func uniqueMatcherName(flowName, prefix string, index int, used map[string]bool) string {
	name := sanitizeName(flowName)
	if name == "" {
		name = fmt.Sprintf("flow%d", index+1)
	}
	if prefix != "" {
		name = prefix + "_" + name
	}
	candidate := name
	for n := 2; used[candidate]; n++ {
		candidate = fmt.Sprintf("%s_%d", name, n)
	}
	used[candidate] = true
	return candidate
}

// upstreamHost allows a DNS name or IP literal with an optional port.
var upstreamHost = regexp.MustCompile(`^([A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?(\.[A-Za-z0-9_]([A-Za-z0-9_-]*[A-Za-z0-9_])?)*\.?|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$`)

// validUpstreamURL checks a target URL is http(s)://host[:port] with nothing
// Caddy would read as a placeholder or that reverse_proxy can't honour.
func validUpstreamURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%q is not a valid URL: %v", raw, err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%q must use http or https", raw)
	}
	if u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery {
		return fmt.Errorf("%q must not have user info, a query or a fragment", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("%q must not have a path; reverse_proxy upstreams are scheme, host and port only", raw)
	}
	if !upstreamHost.MatchString(u.Host) || raw != u.Scheme+"://"+u.Host+u.Path {
		return fmt.Errorf("%q has an invalid host", raw)
	}
	return nil
}

func hasTerminal(hs []Handler) bool {
	for _, h := range hs {
		switch v := h.(type) {
		case ReverseProxyHandler, StaticResponseHandler:
			return true
		case ConditionalHandler:
			if hasTerminal([]Handler{v.Inner}) {
				return true
			}
		case SubrouteHandler:
			for _, r := range v.Routes {
				if hasTerminal(r.Handlers) {
					return true
				}
			}
		}
	}
	return false
}

// conditionalTarget holds one RouteRule's TargetEndpoint, upstream URL,
// optional Google auth audience, and the raw Apigee condition that selects
// it. An empty Condition means "always" (unconditional default).
type conditionalTarget struct {
	Condition string
	// NoRoute is a RouteRule with no TargetEndpoint: a matching request
	// reaches no backend.
	NoRoute  bool
	URL      string
	Audience string
	// AuthHeader is the target's <Authentication><HeaderName>.
	AuthHeader string
	Endpoint   apigee.TargetEndpoint
}

func mapFlow(flow apigee.Flow, mc *mapCtx, base string) (*Route, error) {
	route := &Route{}

	// A flow's condition decides which flow's policies run, so anything less
	// than an exact translation fails the transpile.
	if strings.TrimSpace(flow.Condition) != "" {
		flat := strings.Join(strings.Fields(flow.Condition), " ")
		node, err := condition.Parse(flow.Condition)
		if err != nil {
			return nil, fmt.Errorf("condition %q can't be parsed: %v", flat, err)
		}
		m := condition.Translate(node, base)
		if len(m.Unsupported) > 0 {
			return nil, fmt.Errorf("condition %q can't be translated exactly: %s", flat, strings.Join(m.Unsupported, "; "))
		}
		route.Matcher = m
	}

	route.Handlers = append(route.Handlers, mc.steps(flow.Request.Steps, "request")...)
	return route, nil
}

// normaliseCondition puts a multi-line Apigee condition on one line and strips
// one pair of parentheses that wraps all of it. Whitespace and parentheses
// inside string literals are left alone, so the when handler sees each
// literal exactly as the bundle wrote it. A condition with an unterminated
// literal is returned unchanged for the parser to refuse.
func normaliseCondition(s string) string {
	var b strings.Builder
	// wrapEnd is the offset in b of the ")" closing a "(" at offset 0.
	depth, wrapEnd, pendingSpace := 0, -1, false
	for i := 0; i < len(s); {
		c := s[i]
		if condition.IsSpace(c) {
			pendingSpace = true
			i++
			continue
		}
		if pendingSpace && b.Len() > 0 {
			b.WriteByte(' ')
		}
		pendingSpace = false
		if c == '"' || c == '\'' {
			_, end, err := condition.ScanLiteral(s, i)
			if err != nil {
				return s
			}
			b.WriteString(s[i:end])
			i = end
			continue
		}
		switch c {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && wrapEnd == -1 {
				wrapEnd = b.Len()
			}
		}
		b.WriteByte(c)
		i++
	}
	out := b.String()
	if len(out) >= 2 && out[0] == '(' && wrapEnd == len(out)-1 {
		return strings.Trim(out[1:wrapEnd], " ")
	}
	return out
}

// errUnsupportedType marks a policy whose type has no gateway module.
var errUnsupportedType = errors.New("policy type not supported by the gateway")

func mapPolicyToHandler(pol apigee.Policy, bundle *apigee.Bundle, phase string) (Handler, error) {
	// Only assign_message can act on the response. Any other module in a
	// response flow would run on the request, before the upstream.
	if phase == "response" && pol.Type != "AssignMessage" && isSupportedType(pol.Type) {
		return nil, fmt.Errorf("in a response flow: the gateway can only run AssignMessage policies on the response, not %s", pol.Type)
	}
	switch pol.Type {
	case "AssignMessage":
		cfg := buildAssignMessageConfig(pol)
		if to := strings.ToLower(strings.TrimSpace(pol.AssignMessage.AssignTo.Type)); to != "" && phase != "" && to != phase {
			return nil, fmt.Errorf("AssignTo type=%q in a %s flow: the gateway can only modify the message of the phase the step runs in", to, phase)
		}
		if phase != "" {
			cfg.Phase = phase
		}
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.assign_message",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "ServiceCallout":
		cfg := buildServiceCalloutConfig(pol)
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.service_callout",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "Javascript":
		jsc := pol.JavaScriptCallout
		// Resolve ResourceURL to inline source if needed.
		if jsc.Source == "" && jsc.ResourceURL != "" {
			src, err := resolveResourceURL(jsc.ResourceURL, bundle.Dir)
			if err != nil {
				return nil, err
			}
			jsc = &apigee.JavaScriptCallout{
				Source:    src,
				TimeLimit: jsc.TimeLimit,
			}
			pol.JavaScriptCallout = jsc
		}
		if jsc.Source == "" {
			return nil, errors.New("Javascript policy has no Source or ResourceURL")
		}
		cfg := buildJavaScriptCalloutConfig(pol)
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.js_callout",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "RaiseFault":
		cfg := buildRaiseFaultConfig(pol)
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.raise_fault",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "VerifyJWT":
		cfg, err := buildVerifyJWTConfig(pol)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.verify_jwt",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "VerifyGoogleIDToken":
		cfg, err := buildVerifyGoogleIDTokenConfig(pol)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.verify_google_idtoken",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "SpikeArrest":
		cfg := buildSpikeArrestConfig(pol)
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.spike_arrest",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "CORS":
		cfg := buildCORSConfig(pol)
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.cors",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "VerifyAPIKey":
		cfg := buildVerifyAPIKeyConfig(pol)
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.verify_api_key",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "ExtractVariables":
		cfg, err := buildExtractVariablesConfig(pol)
		if err != nil {
			return nil, err
		}
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.extract_vars",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "Quota":
		cfg := buildQuotaConfig(pol)
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.quota",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	case "KeyValueMapOperations":
		cfg := buildKVMConfig(pol)
		raw, _ := json.Marshal(cfg)
		return PolicyHandler{
			Module:     "http.handlers.kvm",
			PolicyName: pol.Name,
			Config:     raw,
		}, nil
	}
	return nil, errUnsupportedType
}

// assignMessageConfig is the JSON shape consumed by assign_message.
type assignMessageConfig struct {
	SetHeaders    map[string]string `json:"set_headers,omitempty"`
	RemoveHeaders []string          `json:"remove_headers,omitempty"`
	AddHeaders    map[string]string `json:"add_headers,omitempty"`
	SetBody       string            `json:"set_body,omitempty"`
	Phase         string            `json:"phase,omitempty"`
}

func buildAssignMessageConfig(pol apigee.Policy) assignMessageConfig {
	am := pol.AssignMessage
	cfg := assignMessageConfig{Phase: "request"}
	if am.AssignTo.Type == "response" {
		cfg.Phase = "response"
	}
	if len(am.Set.Headers) > 0 {
		cfg.SetHeaders = make(map[string]string)
		for _, h := range am.Set.Headers {
			cfg.SetHeaders[h.Name] = h.Value
		}
	}
	if len(am.Remove.Headers) > 0 {
		for _, h := range am.Remove.Headers {
			cfg.RemoveHeaders = append(cfg.RemoveHeaders, h.Name)
		}
	}
	if len(am.Add.Headers) > 0 {
		cfg.AddHeaders = make(map[string]string)
		for _, h := range am.Add.Headers {
			cfg.AddHeaders[h.Name] = h.Value
		}
	}
	if am.Set.Body != "" {
		cfg.SetBody = am.Set.Body
	}
	return cfg
}

// serviceCalloutConfig is the JSON shape consumed by service_callout.
type serviceCalloutConfig struct {
	TargetURL      string `json:"target_url"`
	Method         string `json:"method,omitempty"`
	RequestBodyVar string `json:"request_body_var,omitempty"`
	ResponseVar    string `json:"response_var,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
	// Audience, if set, causes the callout to fetch a Google OIDC ID Token
	// for this audience and attach it as Authorization: Bearer.
	Audience string `json:"audience,omitempty"`
	// WarnRequestHeaders is set when the Apigee policy adds outbound request
	// headers — a feature not supported by the service_callout module.
	WarnRequestHeaders bool `json:"warn_request_headers,omitempty"`
}

// verifyGoogleIDTokenConfig is the JSON shape consumed by verify_google_idtoken.
type verifyGoogleIDTokenConfig struct {
	PolicyName    string   `json:"policy_name"`
	Audience      string   `json:"audience"`
	AllowedEmails []string `json:"allowed_emails,omitempty"`
}

func buildVerifyGoogleIDTokenConfig(pol apigee.Policy) (verifyGoogleIDTokenConfig, error) {
	vg := pol.VerifyGoogleIDToken
	cfg := verifyGoogleIDTokenConfig{
		PolicyName: pol.Name,
		Audience:   vg.Audience,
	}
	for _, e := range vg.AllowedEmails.Emails {
		if e = strings.TrimSpace(e); e != "" {
			cfg.AllowedEmails = append(cfg.AllowedEmails, e)
		}
	}
	if len(cfg.AllowedEmails) == 0 {
		return cfg, errors.New("<AllowedEmails> needs at least one <Email>: without it any Google account can call")
	}
	return cfg, nil
}

func buildServiceCalloutConfig(pol apigee.Policy) serviceCalloutConfig {
	sc := pol.ServiceCallout
	cfg := serviceCalloutConfig{
		TargetURL:      sc.HTTPTargetConnection.URL,
		RequestBodyVar: sc.Request.Variable,
		ResponseVar:    sc.Response,
		TimeoutSeconds: 10,
	}
	if len(sc.Request.SetHeaders) > 0 || len(sc.Request.AddHeaders) > 0 {
		cfg.WarnRequestHeaders = true
	}
	return cfg
}

// jsCalloutConfig is the JSON shape consumed by js_callout.
type jsCalloutConfig struct {
	Source    string `json:"source"`
	TimeoutMs int    `json:"timeout_ms,omitempty"`
}

func buildJavaScriptCalloutConfig(pol apigee.Policy) jsCalloutConfig {
	jsc := pol.JavaScriptCallout
	cfg := jsCalloutConfig{
		Source:    jsc.Source,
		TimeoutMs: jsc.TimeLimit,
	}
	if cfg.TimeoutMs <= 0 {
		cfg.TimeoutMs = 200
	}
	return cfg
}

// raiseFaultConfig is the JSON shape consumed by raise_fault.
type raiseFaultConfig struct {
	StatusCode int    `json:"status_code"`
	Body       string `json:"body,omitempty"`
}

func buildRaiseFaultConfig(pol apigee.Policy) raiseFaultConfig {
	rf := pol.RaiseFault
	code := rf.FaultResponse.Set.StatusCode
	if code == 0 {
		code = 500
	}
	return raiseFaultConfig{
		StatusCode: code,
		Body:       rf.FaultResponse.Set.Payload,
	}
}

// spikeArrestConfig is the JSON shape consumed by spike_arrest.
type spikeArrestConfig struct {
	Rate string `json:"rate"`
}

func buildSpikeArrestConfig(pol apigee.Policy) spikeArrestConfig {
	sa := pol.SpikeArrest
	return spikeArrestConfig{
		Rate: strings.TrimSpace(sa.Rate),
	}
}

// corsConfig is the JSON shape consumed by cors.
type corsConfig struct {
	AllowOrigins     []string `json:"allow_origins,omitempty"`
	AllowMethods     []string `json:"allow_methods,omitempty"`
	AllowHeaders     []string `json:"allow_headers,omitempty"`
	ExposeHeaders    []string `json:"expose_headers,omitempty"`
	MaxAge           int      `json:"max_age,omitempty"`
	AllowCredentials bool     `json:"allow_credentials,omitempty"`
}

func buildCORSConfig(pol apigee.Policy) corsConfig {
	c := pol.CORS
	return corsConfig{
		AllowOrigins:     splitAndTrim(c.AllowOrigins),
		AllowMethods:     splitAndTrim(c.AllowMethods),
		AllowHeaders:     splitAndTrim(c.AllowHeaders),
		ExposeHeaders:    splitAndTrim(c.ExposeHeaders),
		MaxAge:           c.MaxAge,
		AllowCredentials: strings.EqualFold(strings.TrimSpace(c.AllowCredentials), "true"),
	}
}

// splitAndTrim splits a comma-or-whitespace-separated string into trimmed tokens.
func splitAndTrim(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	// Replace commas with spaces, then split on whitespace.
	s = strings.ReplaceAll(s, ",", " ")
	parts := strings.Fields(s)
	var result []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			result = append(result, p)
		}
	}
	return result
}

// verifyAPIKeyConfig is the JSON shape consumed by verify_api_key.
type verifyAPIKeyConfig struct {
	APIKeyRef  string `json:"api_key_ref"`
	PolicyName string `json:"policy_name,omitempty"`
	BasePath   string `json:"base_path,omitempty"`
}

func buildVerifyAPIKeyConfig(pol apigee.Policy) verifyAPIKeyConfig {
	vak := pol.VerifyAPIKey
	return verifyAPIKeyConfig{
		APIKeyRef:  vak.APIKey.Ref,
		PolicyName: pol.Name,
	}
}

// extractVariablesConfig is the JSON shape consumed by extract_vars.
type extractVariablesConfig struct {
	Prefix           string            `json:"prefix,omitempty"`
	HeaderPatterns   map[string]string `json:"header_patterns,omitempty"`
	PathPatterns     []string          `json:"path_patterns,omitempty"`
	VariablePatterns []variablePattern `json:"variable_patterns,omitempty"`
	IgnoreUnresolved bool              `json:"ignore_unresolved,omitempty"`
}

type variablePattern struct {
	Variable string `json:"variable"`
	Pattern  string `json:"pattern"`
}

// buildExtractVariablesConfig maps an ExtractVariables policy. extract_vars
// reads request headers and flow variables only, so any other source fails
// the transpile rather than being read from the client's request.
func buildExtractVariablesConfig(pol apigee.Policy) (extractVariablesConfig, error) {
	ev := pol.ExtractVariables
	cfg := extractVariablesConfig{
		Prefix:           ev.VariablePrefix,
		IgnoreUnresolved: ev.IgnoreUnresolvedVariables,
	}
	fail := func(format string, a ...any) (extractVariablesConfig, error) {
		return extractVariablesConfig{}, fmt.Errorf(format, a...)
	}
	for _, o := range ev.Other {
		return fail("<%s> is not supported by the gateway: extract_vars reads only <Header> and <Variable>", o.XMLName.Local)
	}
	if len(ev.Source) > 1 {
		return fail("has more than one <Source>")
	}
	for _, s := range ev.Source {
		for _, a := range s.Attrs {
			if a.Name.Local != "clearPayload" || strings.TrimSpace(a.Value) != "false" {
				return fail("<Source %s=%q> is not supported", a.Name.Local, a.Value)
			}
		}
		if len(s.Children) > 0 || s.Ref != "" {
			return fail("<Source> must name a message as text")
		}
		// The gateway runs ExtractVariables only in request flows, where
		// message is the request.
		switch src := strings.TrimSpace(s.Text); src {
		case "", "request", "message":
		default:
			return fail("<Source>%s</Source> is not supported: the gateway can only extract from the request; use <Variable name> to read a flow variable such as %s.content", src, src)
		}
	}
	for _, h := range ev.Headers {
		if len(h.Patterns) != 1 {
			return fail("<Header name=%q> needs exactly one <Pattern>", h.Name)
		}
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if _, dup := cfg.HeaderPatterns[name]; dup {
			return fail("<Header name=%q> appears more than once", h.Name)
		}
		if cfg.HeaderPatterns == nil {
			cfg.HeaderPatterns = make(map[string]string)
		}
		cfg.HeaderPatterns[name] = h.Patterns[0].Value
	}
	for _, v := range ev.Variables {
		if len(v.Patterns) != 1 {
			return fail("<Variable name=%q> needs exactly one <Pattern>", v.Name)
		}
		name := strings.TrimSpace(v.Name)
		if err := condition.CheckExtractSource(name); err != nil {
			return fail("<Variable name=%q>: %v", v.Name, err)
		}
		cfg.VariablePatterns = append(cfg.VariablePatterns, variablePattern{Variable: name, Pattern: v.Patterns[0].Value})
	}
	return cfg, nil
}

// quotaConfig is the JSON shape consumed by quota.
// Note: the quota module also supports limit_ref and interval_ref for dynamic
// limits driven from flow variables (e.g. set by verify_api_key). Apigee
// <Allow ref="..."> and <Interval ref="..."> are not currently parsed from the
// XML — only static Allow/Interval values are transpiled.
type quotaConfig struct {
	Allow         int    `json:"allow"`
	Interval      int    `json:"interval"` // in seconds
	IdentifierRef string `json:"identifier_ref,omitempty"`
	PolicyName    string `json:"policy_name,omitempty"`
}

func buildQuotaConfig(pol apigee.Policy) quotaConfig {
	q := pol.Quota
	intervalSecs := q.Interval
	switch strings.ToLower(strings.TrimSpace(q.TimeUnit)) {
	case "minute":
		intervalSecs = q.Interval * 60
	case "hour":
		intervalSecs = q.Interval * 3600
	case "day":
		intervalSecs = q.Interval * 86400
	}
	return quotaConfig{
		Allow:         q.Allow.Count,
		Interval:      intervalSecs,
		IdentifierRef: q.Identifier.Ref,
		PolicyName:    pol.Name,
	}
}

// kvmConfig is the JSON shape consumed by kvm.
// MapName is the Firestore document ID (from mapIdentifier). Entries are the
// static fallback values derived from InitialEntries + Get.assignTo mappings.
// At runtime, Firestore values overlay the static entries. Firestore document
// fields must use the Get.assignTo names (e.g. "getAuthApiBaseUrl"), not the
// KVM key names (e.g. "authApiBaseUrl").
// CacheTTLSeconds is the Firestore cache TTL (from ExpiryTimeInSecs; default 300).
type kvmConfig struct {
	MapName         string            `json:"map_name,omitempty"`
	CacheTTLSeconds int               `json:"cache_ttl_seconds,omitempty"`
	Entries         map[string]string `json:"entries,omitempty"`
}

func buildKVMConfig(pol apigee.Policy) kvmConfig {
	kvm := pol.KVM
	cfg := kvmConfig{
		MapName:         kvm.MapIdentifier,
		CacheTTLSeconds: kvm.ExpiryTimeInSecs,
		Entries:         make(map[string]string),
	}
	// Build a key→value lookup from InitialEntries.
	entryMap := make(map[string]string)
	for _, entry := range kvm.InitialEntries {
		if len(entry.Key.Parameters) > 0 {
			entryMap[entry.Key.Parameters[0]] = entry.Value
		}
	}
	// For each Get, assign the looked-up value to the assignTo flow variable.
	for _, get := range kvm.Gets {
		if get.AssignTo == "" {
			continue
		}
		if len(get.Key.Parameters) > 0 {
			key := get.Key.Parameters[0]
			if val, ok := entryMap[key]; ok {
				cfg.Entries[get.AssignTo] = val
			}
		}
	}
	return cfg
}

// resolveResourceURL reads a jsc:// resource file from the bundle's resources/jsc/ directory.
// resourceURL has the form "jsc://filename.js".
func resolveResourceURL(resourceURL, bundleDir string) (string, error) {
	const prefix = "jsc://"
	if !strings.HasPrefix(resourceURL, prefix) {
		return "", fmt.Errorf("unsupported resource URL scheme: %q", resourceURL)
	}
	filename := strings.TrimPrefix(resourceURL, prefix)
	path := filepath.Join(bundleDir, "resources", "jsc", filename)
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("reading resource %q: %w", filename, err)
	}
	return string(data), nil
}

// resolveTargetForEndpoint returns all RouteRule targets as conditionalTargets.
// Each entry carries the raw Apigee condition, the TargetEndpoint and its
// upstream URL/audience. Apigee stops at the first matching rule, so a
// RouteRule with no TargetEndpoint (NoRoute) is kept, and rules after an
// unconditional NoRoute are dropped. A RouteRule naming a TargetEndpoint the
// bundle lacks, or one with no URL, is an error: skipping it would send its
// requests to the next rule's target. If there are no RouteRules, the first
// available TargetEndpoint is returned as an unconditional target.
func resolveTargetForEndpoint(ep apigee.ProxyEndpoint, bundle *apigee.Bundle) ([]conditionalTarget, error) {
	// Build name → TargetEndpoint lookup.
	byName := make(map[string]apigee.TargetEndpoint, len(bundle.TargetEndpoints))
	for _, te := range bundle.TargetEndpoints {
		byName[te.Name] = te
	}

	pickTarget := func(cond string, te apigee.TargetEndpoint) conditionalTarget {
		t := conditionalTarget{Condition: cond, URL: te.HTTPTargetConnection.URL, Endpoint: te}
		if te.HTTPTargetConnection.Authentication != nil &&
			te.HTTPTargetConnection.Authentication.GoogleIDToken != nil {
			t.Audience = te.HTTPTargetConnection.Authentication.GoogleIDToken.Audience
			t.AuthHeader = te.HTTPTargetConnection.Authentication.HeaderName
		}
		return t
	}

	if len(ep.RouteRules) == 0 {
		for _, te := range bundle.TargetEndpoints {
			if te.HTTPTargetConnection.URL != "" {
				return []conditionalTarget{pickTarget("", te)}, nil
			}
		}
		return nil, nil
	}

	var targets []conditionalTarget
	for _, rr := range ep.RouteRules {
		name := strings.TrimSpace(rr.TargetEndpoint)
		if name == "" {
			targets = append(targets, conditionalTarget{Condition: rr.Condition, NoRoute: true})
			if strings.TrimSpace(rr.Condition) == "" {
				break
			}
			continue
		}
		te, ok := byName[name]
		if !ok {
			return nil, fmt.Errorf("route rule %q names target endpoint %q, which the bundle doesn't have", rr.Name, name)
		}
		if te.HTTPTargetConnection.URL == "" {
			return nil, fmt.Errorf("target endpoint %q has no HTTPTargetConnection URL; the gateway can't route to it", name)
		}
		targets = append(targets, pickTarget(rr.Condition, te))
	}
	if len(targets) == 1 && targets[0].NoRoute && strings.TrimSpace(targets[0].Condition) == "" {
		// An endpoint that never routes keeps the no-target handling.
		return nil, nil
	}
	return targets, nil
}

// sanitizeName converts a flow/policy name to a snake_case Caddy matcher
// identifier. It handles common naming conventions found in Apigee bundles:
//
//	"GetUsers"        → "get_users"       (camelCase)
//	"FLOW"            → "flow"            (ALLCAPS word treated as one word)
//	"BadMethod"       → "bad_method"      (PascalCase)
//	"JWT-Flow"        → "jwt_flow"        (hyphen/non-alnum → separator)
//	"FC-generateJWT"  → "fc_generate_jwt" (mixed)
//
// Rules:
//  1. Non-alphanumeric characters are word boundaries (collapsed to one _).
//  2. A transition from lowercase/digit to uppercase starts a new word.
//  3. A transition from a run of uppercase to uppercase+lowercase starts a new
//     word at the last uppercase letter (e.g. "JWTFlow" → "jwt_flow").
func sanitizeName(name string) string {
	runes := []rune(name)
	var words [][]rune
	var cur []rune

	flush := func() {
		if len(cur) > 0 {
			words = append(words, cur)
			cur = nil
		}
	}

	for i, r := range runes {
		isAlpha := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		isDigit := r >= '0' && r <= '9'
		isUpper := r >= 'A' && r <= 'Z'

		if !isAlpha && !isDigit {
			// Non-alphanumeric → word boundary.
			flush()
			continue
		}

		if len(cur) == 0 {
			cur = append(cur, r)
			continue
		}

		prevUpper := cur[len(cur)-1] >= 'A' && cur[len(cur)-1] <= 'Z'

		if isUpper {
			// Peek ahead: if next char is lowercase, this upper starts a new word
			// (handles "JWTFlow" → ["JWT","Flow"]).
			nextIsLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			if !prevUpper || (nextIsLower && len(cur) > 1) {
				flush()
			}
		} else {
			// Lowercase/digit after uppercase(s) — if previous was upper and the
			// one before that was also upper, split before the previous upper
			// (handles "HTMLParser" → ["HTML","Parser"]).
			_ = prevUpper // transition handled by the upper branch above
		}

		cur = append(cur, r)
	}
	flush()

	var b strings.Builder
	for i, word := range words {
		if i > 0 {
			b.WriteByte('_')
		}
		for _, r := range word {
			if r >= 'A' && r <= 'Z' {
				b.WriteRune(r + 32)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// setVerifyAPIKeyBasePath gives every verify_api_key in routes the endpoint's
// base path, so products are matched against the proxy rather than a request
// path that strip_prefix or other rewrites have changed.
func setVerifyAPIKeyBasePath(routes []*Route, basePath string) {
	bp := strings.TrimSuffix(strings.TrimSpace(basePath), "/")
	if bp == "" {
		bp = "/"
	}
	var set func(Handler) Handler
	set = func(h Handler) Handler {
		switch v := h.(type) {
		case SubrouteHandler:
			setVerifyAPIKeyBasePath(v.Routes, basePath)
			return v
		case ConditionalHandler:
			v.Inner = set(v.Inner)
			return v
		case PolicyHandler:
			if v.Module != "http.handlers.verify_api_key" {
				return v
			}
			var cfg verifyAPIKeyConfig
			_ = json.Unmarshal(v.Config, &cfg)
			cfg.BasePath = bp
			v.Config, _ = json.Marshal(cfg)
			return v
		}
		return h
	}
	for _, r := range routes {
		for i, h := range r.Handlers {
			r.Handlers[i] = set(h)
		}
	}
}
