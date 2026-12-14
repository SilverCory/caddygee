package apigeecompat

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(Conditional{})
	httpcaddyfile.RegisterHandlerDirective("when", parseConditionalCaddyfile)
}

// Conditional is the when Caddy module.
// It evaluates an Apigee condition expression at request time and only invokes
// its inner handler when the condition is true. The condition is evaluated
// against the current request and flow variables.
type Conditional struct {
	// Condition is the raw Apigee condition expression, e.g.
	// "request.verb = \"POST\" AND proxy.pathsuffix = \"/graphql/current-user\""
	Condition string `json:"condition"`
	// Inner is the handler to invoke when the condition is true.
	// Uses Caddy's inline module loading (handler key identifies the module).
	Inner json.RawMessage `json:"inner" caddy:"namespace=http.handlers inline_key=handler"`

	inner  caddyhttp.MiddlewareHandler
	logger *zap.Logger

	node     condNode // nil when the condition doesn't parse, which never matches
	parseErr error
}

// CaddyModule returns the Caddy module metadata.
func (Conditional) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.when",
		New: func() caddy.Module { return new(Conditional) },
	}
}

// Provision decodes and provisions the inner handler.
func (c *Conditional) Provision(ctx caddy.Context) error {
	c.logger = ctx.Logger()
	if c.Condition == "" {
		return fmt.Errorf("when: condition is required")
	}
	if len(c.Inner) == 0 {
		return fmt.Errorf("when: inner handler is required")
	}

	// Decode the handler module ID from the inner JSON.
	var m map[string]json.RawMessage
	if err := json.Unmarshal(c.Inner, &m); err != nil {
		return fmt.Errorf("when: decoding inner handler: %w", err)
	}
	var handlerID string
	if err := json.Unmarshal(m["handler"], &handlerID); err != nil {
		return fmt.Errorf("when: reading inner handler id: %w", err)
	}

	val, err := ctx.LoadModule(c, "Inner")
	if err != nil {
		return fmt.Errorf("when: loading inner module %q: %w", handlerID, err)
	}
	h, ok := val.(caddyhttp.MiddlewareHandler)
	if !ok {
		return fmt.Errorf("when: inner module %q does not implement MiddlewareHandler", handlerID)
	}
	c.inner = h
	c.node, c.parseErr = parseCondition(c.Condition)
	// A condition that can't be parsed is refused rather than treated as false:
	// "never true" would silently skip the step it guards, such as a key check.
	if c.parseErr != nil {
		return fmt.Errorf("when: condition %q can't be parsed: %w", c.Condition, c.parseErr)
	}
	return nil
}

// compiled returns the condition parsed in Provision, or parses it now for a
// handler that wasn't provisioned.
func (c *Conditional) compiled() condNode {
	if c.node != nil || c.parseErr != nil {
		return c.node
	}
	n, _ := parseCondition(c.Condition)
	return n
}

// ServeHTTP evaluates the condition and conditionally invokes the inner handler.
func (c *Conditional) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	fs, _ := GetFlowState(r.Context())
	node := c.compiled()
	matched := node != nil && node.eval(r, fs)
	debugLog(r, c.logger, "when: evaluated",
		zap.String("condition", c.Condition),
		zap.Bool("matched", matched),
	)
	if matched {
		return c.inner.ServeHTTP(w, r, next)
	}
	return next.ServeHTTP(w, r)
}

func parseConditionalCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var c Conditional
	for h.Next() {
		c.Condition = conditionFromArgs(h)
		// Parse the inner handler block, e.g.:
		//   when environment.name = "preview" {
		//       spike_arrest 10ps
		//   }
		for h.NextBlock(0) {
			if len(c.Inner) > 0 {
				return nil, h.Errf("when: takes one handler; wrap several in a route block")
			}
			var err error
			switch h.Val() {
			case "route":
				c.Inner, err = parseInnerRoute(h)
			case "reverse_proxy":
				c.Inner, err = parseInnerReverseProxy(h)
			default:
				c.Inner, err = parseInnerDirective(h)
			}
			if err != nil {
				return nil, err
			}
		}
	}
	if c.Condition == "" {
		return nil, fmt.Errorf("when: condition argument is required")
	}
	if len(c.Inner) == 0 {
		return nil, fmt.Errorf("when: inner handler block is required")
	}
	return &c, nil
}

// parseInnerRoute parses the route block at the cursor into a subroute whose
// handlers keep their written order.
func parseInnerRoute(h httpcaddyfile.Helper) (json.RawMessage, error) {
	seg := h.NextSegment()
	if len(seg) < 2 || seg[1].Text != "{" {
		return nil, h.Errf("when: an inner route takes no matcher and needs a block")
	}
	sr, err := parseRouteSegment(h, seg)
	if err != nil {
		return nil, err
	}
	var warnings []caddyconfig.Warning
	return caddyconfig.JSONModuleObject(sr, "handler", "subroute", &warnings), nil
}

// innerParsers are this package's directives, parsed inside a when block by
// their own parsers so every setting they take is kept.
var innerParsers = map[string]func(httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error){
	"access_log":            parseAccessLogCaddyfile,
	"assign_message":        parseAssignMessageCaddyfile,
	"cors":                  parseCORSCaddyfile,
	"extract_vars":          parseExtractVariablesCaddyfile,
	"flow_state":            parseFlowStateCaddyfile,
	"google_auth":           parseGoogleAuthCaddyfile,
	"js_callout":            parseJavaScriptCalloutCaddyfile,
	"kvm":                   parseKVMCaddyfile,
	"quota":                 parseQuotaCaddyfile,
	"raise_fault":           parseRaiseFaultCaddyfile,
	"reject_ambiguous_path": parseRejectAmbiguousPathCaddyfile,
	"service_callout":       parseServiceCalloutCaddyfile,
	"spike_arrest":          parseSpikeArrestCaddyfile,
	"verify_api_key":        parseVerifyAPIKeyCaddyfile,
	"verify_google_idtoken": parseVerifyGoogleIDTokenCaddyfile,
	"verify_jwt":            parseVerifyJWTCaddyfile,
}

// parseInnerDirective parses the directive at the cursor with its own parser.
// Caddy's built-in directives, whose parsers aren't exported, are parsed as
// the only handler of a route, which is then unwrapped.
func parseInnerDirective(h httpcaddyfile.Helper) (json.RawMessage, error) {
	directive := h.Val()
	if parse, ok := innerParsers[directive]; ok {
		handler, err := parse(httpcaddyfile.Helper{Dispenser: h.NewFromNextSegment()})
		if err != nil {
			return nil, err
		}
		mod, ok := handler.(caddy.Module)
		if !ok {
			return nil, h.Errf("when: %s is not a module", directive)
		}
		return caddyconfig.JSONModuleObject(handler, "handler", mod.CaddyModule().ID.Name(), nil), nil
	}
	seg := h.NextSegment()
	first, last := seg[0], seg[len(seg)-1]
	route := caddyfile.Token{File: first.File, Line: first.Line - 1, Text: "route"}
	brace := route
	brace.Text = "{"
	end := caddyfile.Token{File: last.File, Line: last.Line + 1, Text: "}"}
	wrapped := append([]caddyfile.Token{route, brace}, seg...)
	wrapped = append(wrapped, end)
	sr, err := parseRouteSegment(h, wrapped)
	if err != nil {
		return nil, err
	}
	// The route directive yields a subroute holding our one handler.
	if len(sr.Routes) == 1 && len(sr.Routes[0].HandlersRaw) == 1 {
		var outer struct {
			Routes caddyhttp.RouteList `json:"routes"`
		}
		if err := json.Unmarshal(sr.Routes[0].HandlersRaw[0], &outer); err == nil &&
			len(outer.Routes) == 1 && len(outer.Routes[0].MatcherSetsRaw) == 0 && len(outer.Routes[0].HandlersRaw) == 1 {
			return outer.Routes[0].HandlersRaw[0], nil
		}
	}
	return nil, h.Errf("when: %s must be a single handler; wrap several in a route block", directive)
}

// parseRouteSegment parses route tokens with Caddy's own route directive,
// wrapped in a synthetic segment. ParseSegmentAsSubroute alone would sort the
// handlers by directive order, which our directives don't have.
func parseRouteSegment(h httpcaddyfile.Helper, seg []caddyfile.Token) (*caddyhttp.Subroute, error) {
	first, last := seg[0], seg[len(seg)-1]
	open := caddyfile.Token{File: first.File, Line: first.Line - 1, Text: "when_route"}
	brace := open
	brace.Text = "{"
	end := caddyfile.Token{File: last.File, Line: last.Line + 1, Text: "}"}
	tokens := append([]caddyfile.Token{open, brace}, seg...)
	tokens = append(tokens, end)
	mh, err := httpcaddyfile.ParseSegmentAsSubroute(h.WithDispenser(caddyfile.NewDispenser(tokens)))
	if err != nil {
		return nil, err
	}
	sr, ok := mh.(*caddyhttp.Subroute)
	if !ok {
		return nil, h.Errf("when: parsing a route gave %T", mh)
	}
	return sr, nil
}

// parseInnerReverseProxy writes reverse_proxy as the fragment upstream checks
// expect: one upstream, with TLS when the URL is https.
func parseInnerReverseProxy(h httpcaddyfile.Helper) (json.RawMessage, error) {
	args := h.RemainingArgs()
	if len(args) != 1 || h.NextBlock(1) {
		return nil, h.Errf("when: reverse_proxy takes one upstream URL and no block")
	}
	host := stripScheme(args[0])
	isHTTPS := strings.HasPrefix(args[0], "https://")
	if isHTTPS && !strings.Contains(host, ":") {
		host = host + ":443"
	}
	if isHTTPS {
		return json.RawMessage(fmt.Sprintf(
			`{"handler":"reverse_proxy","upstreams":[{"dial":%s}],"transport":{"protocol":"http","tls":{}}}`,
			jsonString(host),
		)), nil
	}
	return json.RawMessage(fmt.Sprintf(`{"handler":"reverse_proxy","upstreams":[{"dial":%s}]}`, jsonString(host))), nil
}

// jsonString returns s as a JSON string literal.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// stripScheme removes https:// or http:// from a URL, returning host:port.
func stripScheme(u string) string {
	for _, pfx := range []string{"https://", "http://"} {
		if strings.HasPrefix(u, pfx) {
			return u[len(pfx):]
		}
	}
	return u
}

// Interface guards.
var (
	_ caddy.Module                = Conditional{}
	_ caddy.Provisioner           = (*Conditional)(nil)
	_ caddyhttp.MiddlewareHandler = (*Conditional)(nil)
	_ caddyfile.Unmarshaler       = (*Conditional)(nil)
)

// UnmarshalCaddyfile satisfies the interface.
func (c *Conditional) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { return nil }

// conditionFromArgs rebuilds the condition from the directive's arguments. The
// Caddyfile lexer strips quotes, so quoted arguments are re-quoted to keep
// string literals with spaces or operators intact. A single quoted argument is
// the whole condition.
func conditionFromArgs(h httpcaddyfile.Helper) string {
	var parts []string
	var quoted []bool
	for h.NextArg() {
		parts = append(parts, h.Val())
		quoted = append(quoted, h.Token().Quoted())
	}
	if len(parts) == 1 && quoted[0] {
		return parts[0]
	}
	for i, p := range parts {
		if quoted[i] {
			parts[i] = `"` + strings.ReplaceAll(p, `"`, `\"`) + `"`
		}
	}
	return strings.Join(parts, " ")
}
