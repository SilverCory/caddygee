package apigeecompat

import (
	"encoding/base64"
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
			innerDirective := h.Val()
			innerArgs := h.RemainingArgs()
			// Build a minimal JSON object for known inner handlers.
			switch innerDirective {
			case "route":
				if len(innerArgs) > 0 {
					return nil, h.Errf("when: an inner route takes no matcher")
				}
				inner, err := parseInnerRoute(h)
				if err != nil {
					return nil, err
				}
				c.Inner = inner
			case "reverse_proxy":
				if len(innerArgs) == 0 {
					return nil, h.ArgErr()
				}
				host := stripScheme(innerArgs[0])
				isHTTPS := strings.HasPrefix(innerArgs[0], "https://")
				if isHTTPS && !strings.Contains(host, ":") {
					host = host + ":443"
				}
				if isHTTPS {
					c.Inner = json.RawMessage(fmt.Sprintf(
						`{"handler":"reverse_proxy","upstreams":[{"dial":%s}],"transport":{"protocol":"http","tls":{}}}`,
						jsonString(host),
					))
				} else {
					c.Inner = json.RawMessage(fmt.Sprintf(
						`{"handler":"reverse_proxy","upstreams":[{"dial":%s}]}`,
						jsonString(host),
					))
				}
			case "google_auth":
				if len(innerArgs) == 0 {
					return nil, h.ArgErr()
				}
				c.Inner = json.RawMessage(fmt.Sprintf(
					`{"handler":"google_auth","audience":%s}`,
					jsonString(innerArgs[0]),
				))
			case "verify_jwt":
				var algorithm, jwksURI, publicKey, issuer, audience, policyName string
				for h.NextBlock(1) {
					switch h.Val() {
					case "algorithm":
						if h.NextArg() {
							algorithm = h.Val()
						}
					case "jwks_uri":
						if h.NextArg() {
							jwksURI = h.Val()
						}
					case "public_key":
						if h.NextArg() {
							publicKey = h.Val()
						}
					case "issuer":
						if h.NextArg() {
							issuer = h.Val()
						}
					case "audience":
						if h.NextArg() {
							audience = h.Val()
						}
					case "policy_name":
						if h.NextArg() {
							policyName = h.Val()
						}
					}
				}
				obj := fmt.Sprintf(`{"handler":"verify_jwt","algorithm":%s,"policy_name":%s`,
					jsonString(algorithm), jsonString(policyName))
				if jwksURI != "" {
					obj += fmt.Sprintf(`,"jwks_uri":%s`, jsonString(jwksURI))
				}
				if publicKey != "" {
					obj += fmt.Sprintf(`,"public_key":%s`, jsonString(publicKey))
				}
				if issuer != "" {
					obj += fmt.Sprintf(`,"issuer":%s`, jsonString(issuer))
				}
				if audience != "" {
					obj += fmt.Sprintf(`,"audience":%s`, jsonString(audience))
				}
				obj += `}`
				c.Inner = json.RawMessage(obj)
			case "raise_fault":
				var statusCode int
				var body string
				for h.NextBlock(1) {
					switch h.Val() {
					case "status_code":
						if h.NextArg() {
							fmt.Sscanf(h.Val(), "%d", &statusCode)
						}
					case "body":
						if h.NextArg() {
							body = h.Val()
						}
					}
				}
				obj := fmt.Sprintf(`{"handler":"raise_fault","status_code":%d`, statusCode)
				if body != "" {
					obj += fmt.Sprintf(`,"body":%s`, jsonString(body))
				}
				obj += `}`
				c.Inner = json.RawMessage(obj)
			case "spike_arrest":
				var rate string
				if len(innerArgs) > 0 {
					rate = innerArgs[0]
				}
				for h.NextBlock(1) {
					switch h.Val() {
					case "rate":
						if h.NextArg() {
							rate = h.Val()
						}
					}
				}
				c.Inner = json.RawMessage(fmt.Sprintf(`{"handler":"spike_arrest","rate":%s}`, jsonString(rate)))
			case "cors":
				// Drain the block; CORS config is fully in JSON.
				for h.NextBlock(1) {
					_ = h.Val()
					_ = h.RemainingArgs()
				}
				c.Inner = json.RawMessage(`{"handler":"cors"}`)
			case "verify_api_key":
				var apiKeyRef, policyName, basePath string
				for h.NextBlock(1) {
					switch h.Val() {
					case "api_key_ref":
						if h.NextArg() {
							apiKeyRef = h.Val()
						}
					case "policy_name":
						if h.NextArg() {
							policyName = h.Val()
						}
					case "base_path":
						if h.NextArg() {
							basePath = h.Val()
						}
					}
				}
				obj := `{"handler":"verify_api_key"`
				if apiKeyRef != "" {
					obj += fmt.Sprintf(`,"api_key_ref":%s`, jsonString(apiKeyRef))
				}
				if policyName != "" {
					obj += fmt.Sprintf(`,"policy_name":%s`, jsonString(policyName))
				}
				if basePath != "" {
					obj += fmt.Sprintf(`,"base_path":%s`, jsonString(basePath))
				}
				obj += `}`
				c.Inner = json.RawMessage(obj)
			case "extract_vars":
				var prefix string
				headerPatterns := make(map[string]string)
				var pathPatterns []string
				for h.NextBlock(1) {
					switch h.Val() {
					case "prefix":
						if h.NextArg() {
							prefix = h.Val()
						}
					case "header_pattern":
						args := h.RemainingArgs()
						if len(args) >= 2 {
							headerPatterns[args[0]] = args[1]
						}
					case "path_pattern":
						if h.NextArg() {
							pathPatterns = append(pathPatterns, h.Val())
						}
					default:
						_ = h.RemainingArgs()
					}
				}
				obj := `{"handler":"extract_vars","ignore_unresolved":true`
				if prefix != "" {
					obj += fmt.Sprintf(`,"prefix":%s`, jsonString(prefix))
				}
				if len(headerPatterns) > 0 {
					hpBytes, _ := json.Marshal(headerPatterns)
					obj += fmt.Sprintf(`,"header_patterns":%s`, string(hpBytes))
				}
				if len(pathPatterns) > 0 {
					ppBytes, _ := json.Marshal(pathPatterns)
					obj += fmt.Sprintf(`,"path_patterns":%s`, string(ppBytes))
				}
				obj += `}`
				c.Inner = json.RawMessage(obj)
			case "quota":
				var allow, interval int
				var identifierRef, policyName string
				for h.NextBlock(1) {
					switch h.Val() {
					case "allow":
						if h.NextArg() {
							fmt.Sscanf(h.Val(), "%d", &allow)
						}
					case "interval":
						if h.NextArg() {
							fmt.Sscanf(h.Val(), "%d", &interval)
						}
					case "identifier_ref":
						if h.NextArg() {
							identifierRef = h.Val()
						}
					case "policy_name":
						if h.NextArg() {
							policyName = h.Val()
						}
					}
				}
				obj := fmt.Sprintf(`{"handler":"quota","allow":%d,"interval":%d`, allow, interval)
				if identifierRef != "" {
					obj += fmt.Sprintf(`,"identifier_ref":%s`, jsonString(identifierRef))
				}
				if policyName != "" {
					obj += fmt.Sprintf(`,"policy_name":%s`, jsonString(policyName))
				}
				obj += `}`
				c.Inner = json.RawMessage(obj)
			case "kvm":
				entries := make(map[string]string)
				for h.NextBlock(1) {
					switch h.Val() {
					case "entry":
						args := h.RemainingArgs()
						if len(args) >= 2 {
							entries[args[0]] = args[1]
						}
					}
				}
				entriesBytes, _ := json.Marshal(entries)
				c.Inner = json.RawMessage(fmt.Sprintf(`{"handler":"kvm","entries":%s}`, string(entriesBytes)))
			case "js_callout":
				// Parse the nested source/timeout_ms block.
				var source string
				var timeoutMs int
				for h.NextBlock(1) {
					switch h.Val() {
					case "source":
						if h.NextArg() {
							source = h.Val()
						}
					case "source_base64":
						if h.NextArg() {
							src, err := base64.StdEncoding.DecodeString(h.Val())
							if err != nil {
								return nil, h.Errf("invalid source_base64: %v", err)
							}
							source = string(src)
						}
					case "timeout_ms":
						if h.NextArg() {
							fmt.Sscanf(h.Val(), "%d", &timeoutMs)
						}
					}
				}
				obj := fmt.Sprintf(`{"handler":"js_callout","source":%s`, jsonString(source))
				if timeoutMs > 0 {
					obj += fmt.Sprintf(`,"timeout_ms":%d`, timeoutMs)
				}
				obj += `}`
				c.Inner = json.RawMessage(obj)
			case "verify_google_idtoken":
				var policyName, audience string
				var allowedEmails []string
				for h.NextBlock(1) {
					switch h.Val() {
					case "policy_name":
						if h.NextArg() {
							policyName = h.Val()
						}
					case "audience":
						if h.NextArg() {
							audience = h.Val()
						}
					case "allowed_emails":
						allowedEmails = append(allowedEmails, h.RemainingArgs()...)
					}
				}
				obj := fmt.Sprintf(`{"handler":"verify_google_idtoken","policy_name":%s,"audience":%s`,
					jsonString(policyName), jsonString(audience))
				if len(allowedEmails) > 0 {
					b, _ := json.Marshal(allowedEmails)
					obj += fmt.Sprintf(`,"allowed_emails":%s`, string(b))
				}
				obj += `}`
				c.Inner = json.RawMessage(obj)
			case "assign_message":
				setHeaders := make(map[string]string)
				addHeaders := make(map[string]string)
				var removeHeaders []string
				var phase, setBody string
				for h.NextBlock(1) {
					switch h.Val() {
					case "phase":
						if h.NextArg() {
							phase = h.Val()
						}
					case "set_header":
						args := h.RemainingArgs()
						if len(args) >= 2 {
							setHeaders[args[0]] = args[1]
						}
					case "add_header":
						args := h.RemainingArgs()
						if len(args) >= 2 {
							addHeaders[args[0]] = args[1]
						}
					case "remove_header":
						if h.NextArg() {
							removeHeaders = append(removeHeaders, h.Val())
						}
					case "set_body":
						if h.NextArg() {
							setBody = h.Val()
						}
					}
				}
				obj := `{"handler":"assign_message"`
				if phase != "" {
					obj += fmt.Sprintf(`,"phase":%s`, jsonString(phase))
				}
				if len(setHeaders) > 0 {
					b, _ := json.Marshal(setHeaders)
					obj += fmt.Sprintf(`,"set_headers":%s`, string(b))
				}
				if len(addHeaders) > 0 {
					b, _ := json.Marshal(addHeaders)
					obj += fmt.Sprintf(`,"add_headers":%s`, string(b))
				}
				if len(removeHeaders) > 0 {
					b, _ := json.Marshal(removeHeaders)
					obj += fmt.Sprintf(`,"remove_headers":%s`, string(b))
				}
				if setBody != "" {
					obj += fmt.Sprintf(`,"set_body":%s`, jsonString(setBody))
				}
				obj += `}`
				c.Inner = json.RawMessage(obj)
			default:
				// For handlers with a sub-block, drain the block without capturing
				// it — the inner handler key alone is sufficient for zero-config
				// handlers (e.g. assign_message, raise_fault, etc.)
				// that carry all their config at provision time.
				for h.NextBlock(1) {
					_ = h.Val()
					_ = h.RemainingArgs()
				}
				c.Inner = json.RawMessage(fmt.Sprintf(`{"handler":%s}`, jsonString(innerDirective)))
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
// handlers keep their written order. The block is wrapped in a synthetic
// segment so Caddy's own route directive parses it; ParseSegmentAsSubroute
// alone would sort the handlers by directive order and reject ours.
func parseInnerRoute(h httpcaddyfile.Helper) (json.RawMessage, error) {
	seg := h.NextSegment()
	if len(seg) < 2 {
		return nil, h.Errf("when: inner route needs a block")
	}
	first, last := seg[0], seg[len(seg)-1]
	open := caddyfile.Token{File: first.File, Line: first.Line - 1, Text: "when_route"}
	brace := open
	brace.Text = "{"
	end := caddyfile.Token{File: last.File, Line: last.Line + 1, Text: "}"}
	tokens := append([]caddyfile.Token{open, brace}, seg...)
	tokens = append(tokens, end)
	sr, err := httpcaddyfile.ParseSegmentAsSubroute(h.WithDispenser(caddyfile.NewDispenser(tokens)))
	if err != nil {
		return nil, err
	}
	var warnings []caddyconfig.Warning
	return caddyconfig.JSONModuleObject(sr, "handler", "subroute", &warnings), nil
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
