package transpiler

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"caddygee/internal/condition"
	"caddygee/internal/idtokenbind"
)

var defaultTrustedProxies = []string{"130.211.0.0/22", "35.191.0.0/16"}

func cloudRunGlobalBlock(opts Options) string {
	adminAddr, trustedProxies, logLevel := opts.AdminAddress, opts.TrustedProxies, opts.LogLevel
	if adminAddr == "" {
		adminAddr = "localhost:2019"
	}
	if len(trustedProxies) == 0 {
		trustedProxies = defaultTrustedProxies
	}
	if logLevel == "" {
		logLevel = "INFO"
	}
	firestoreBlock := ""
	if ValidFirestoreProjectID(opts.FirestoreProjectID) {
		firestoreBlock = "\tfirestore_app {\n\t\tproject_id " + opts.FirestoreProjectID + "\n"
		if ValidFirestoreDatabaseID(opts.FirestoreDatabaseID) {
			firestoreBlock += "\t\tdatabase_id " + opts.FirestoreDatabaseID + "\n"
		}
		firestoreBlock += "\t}\n"
	}
	return fmt.Sprintf("{"+`
	admin %s
	auto_https off
	servers {
		trusted_proxies static %s
	}
	log {
		output stdout
		format json
		level %s
	}
%s}
`, adminAddr, strings.Join(trustedProxies, " "), logLevel, firestoreBlock)
}

// validProjectID matches a bare GCP project ID. The value is interpolated into
// the Caddyfile, so anything else must never reach it.
var validProjectID = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)

// validDatabaseID matches a Firestore database ID other than "(default)", which is omitted.
var validDatabaseID = regexp.MustCompile(`^[a-z][a-z0-9-]{2,61}[a-z0-9]$`)

// ValidFirestoreProjectID reports whether id will be emitted into the firestore_app block.
func ValidFirestoreProjectID(id string) bool { return validProjectID.MatchString(id) }

// ValidFirestoreDatabaseID reports whether id will be emitted as database_id.
func ValidFirestoreDatabaseID(id string) bool { return validDatabaseID.MatchString(id) }

// reject_ambiguous_path is ordered before every other directive, so tenant
// routes only ever see a path that routing, policies and upstreams agree on.
func cloudRunServerDirectives(opts Options) string {
	deploy := opts.DeployAddress
	if deploy == "" {
		deploy = "127.0.0.1:9090"
	}
	health := "200"
	if opts.Starting {
		health = "503"
	}
	return `
	access_log
	reject_ambiguous_path
	handle /health {
		respond ` + health + `
	}
	handle /deploy {
		reverse_proxy ` + deploy + `
	}
`
}

// EmitCaddyfile serialises a CaddyConfig to a human-readable Caddyfile.
// opts controls whether to emit a fragment (no server block) or a full Caddyfile
// with optional Cloud Run global options. It fails if a value from the bundle
// can't be written safely.
func EmitCaddyfile(cfg *CaddyConfig, opts Options) (string, error) {
	e := &cfEmitter{}
	b := &e.b

	if len(cfg.Skipped) > 0 {
		for _, name := range cfg.Skipped {
			if !policyNamePattern.MatchString(name) {
				return "", fmt.Errorf("skipped policy name %q can't be written to a comment", name)
			}
		}
		fmt.Fprintf(b, "# skipped: %s\n", strings.Join(cfg.Skipped, ", "))
	}

	// M4: Sort server keys for deterministic output.
	srvKeys := make([]string, 0, len(cfg.Servers))
	for k := range cfg.Servers {
		srvKeys = append(srvKeys, k)
	}
	sort.Strings(srvKeys)

	if opts.Fragment {
		// Fragment mode: emit only the inner route content for one server,
		// no global block, no server block wrapper.
		for _, srvKey := range srvKeys {
			e.routes(cfg.Servers[srvKey].Routes, "\t")
		}
		if e.err != nil {
			return "", e.err
		}
		return b.String(), nil
	}

	if opts.CloudRun {
		b.WriteString(cloudRunGlobalBlock(opts))
	}

	for _, srvKey := range srvKeys {
		srv := cfg.Servers[srvKey]
		addr := ":443"
		if len(srv.Listen) > 0 {
			addr = srv.Listen[0]
		}
		fmt.Fprintf(b, "\n%s {\n", addr)

		if opts.CloudRun {
			b.WriteString(cloudRunServerDirectives(opts))
		}

		e.routes(srv.Routes, "\t")

		fmt.Fprintf(b, "}\n")
	}

	if e.err != nil {
		return "", e.err
	}
	return b.String(), nil
}

// cfEmitter writes Caddyfile text and keeps the first value it couldn't
// write safely.
type cfEmitter struct {
	b   strings.Builder
	err error
}

func (e *cfEmitter) fail(err error) {
	if e.err == nil {
		e.err = err
	}
}

// line writes one directive line from already-quoted tokens.
func (e *cfEmitter) line(indent string, tokens ...string) {
	e.b.WriteString(indent)
	e.b.WriteString(strings.Join(tokens, " "))
	e.b.WriteByte('\n')
}

// arg returns v as one Caddyfile token, bare when that is unambiguous.
func (e *cfEmitter) arg(where, v string) string {
	s, err := caddyfileToken(v, true)
	if err != nil {
		e.fail(fmt.Errorf("%s: %w", where, err))
		return `""`
	}
	return s
}

// str returns v as one quoted Caddyfile token.
func (e *cfEmitter) str(where, v string) string {
	s, err := caddyfileToken(v, false)
	if err != nil {
		e.fail(fmt.Errorf("%s: %w", where, err))
		return `""`
	}
	return s
}

// first returns v as the first argument of a directive, which Caddy reads as
// a request matcher when it starts with "/" or "@" or is "*".
func (e *cfEmitter) first(where, v string) string {
	if strings.HasPrefix(v, "/") || strings.HasPrefix(v, "@") || v == "*" || v == "" {
		e.fail(fmt.Errorf("%s: %q can't be the first argument of a directive", where, v))
		return `""`
	}
	return e.arg(where, v)
}

// header returns a header field name for a directive argument.
func (e *cfEmitter) header(where, v string) string {
	if !headerToken.MatchString(v) {
		e.fail(fmt.Errorf("%s: %q is not a valid header name", where, v))
		return `""`
	}
	return v
}

// headerToken is an RFC 9110 field name that Caddy's matchers read
// literally: no leading "!", which the header matcher treats as negation.
var headerToken = regexp.MustCompile("^[A-Za-z0-9#$%&'*+.^_`|~-][A-Za-z0-9!#$%&'*+.^_`|~-]*$")

// bareToken is a value that needs no quoting and that the Caddyfile lexer
// reads as one plain token.
var bareToken = regexp.MustCompile(`^[A-Za-z0-9._~:/=+,@%*-]+$`)

// caddyfileToken quotes v so the Caddyfile lexer reads back exactly v as a
// single token. Caddy has no escape for "{$", which it replaces with an
// environment variable anywhere in the file, so a value holding it is refused,
// as is one that neither quoting style can carry.
func caddyfileToken(v string, allowBare bool) (string, error) {
	if !utf8.ValidString(v) {
		return "", errors.New("value is not valid UTF-8")
	}
	if strings.Contains(v, "{$") {
		return "", errors.New("value contains \"{$\", which Caddy would replace with an environment variable")
	}
	for _, r := range v {
		if (r < 0x20 && r != '\n' && r != '\r' && r != '\t') || r == 0x7f {
			return "", fmt.Errorf("value contains control character %U", r)
		}
	}
	if allowBare && bareToken.MatchString(v) {
		return v, nil
	}
	// Inside double quotes the lexer only unescapes \", so a backslash right
	// before a quote, or at the end, can't be written.
	dq := !strings.Contains(v, `\"`) && !strings.HasSuffix(v, `\`)
	multiline := strings.ContainsAny(v, "\n\r")
	switch {
	case dq && !multiline:
		return `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`, nil
	case !strings.Contains(v, "`"):
		return "`" + v + "`", nil
	case dq:
		return `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`, nil
	}
	return "", errNotQuotable
}

var errNotQuotable = errors.New("value has both a backtick and a backslash before a quote, which a Caddyfile token can't hold")

// routes writes named matchers and route blocks at the given indent level.
func (e *cfEmitter) routes(routes []*Route, indent string) {
	e.matchers(routes, indent)
	e.routeBlocks(routes, indent)
}

// matchers declares the named matchers of routes and of every route nested
// in them, since Caddyfile matchers can only be declared in the site block.
func (e *cfEmitter) matchers(routes []*Route, indent string) {
	for _, route := range routes {
		e.matcher(route, indent)
		for _, h := range route.Handlers {
			if s, ok := h.(SubrouteHandler); ok {
				e.matchers(s.Routes, indent)
			}
		}
	}
}

var matcherNamePattern = regexp.MustCompile(`^[a-z0-9_]+$`)

func (e *cfEmitter) matcher(route *Route, indent string) {
	m := route.Matcher
	if m == nil {
		return
	}
	if len(m.Unsupported) > 0 {
		e.fail(fmt.Errorf("matcher @%s: condition not translatable: %s", route.MatcherName, strings.Join(m.Unsupported, "; ")))
		return
	}
	if !m.HasConstraints() {
		return
	}
	if !matcherNamePattern.MatchString(route.MatcherName) {
		e.fail(fmt.Errorf("route with a condition has an invalid matcher name %q", route.MatcherName))
		return
	}
	where := "matcher @" + route.MatcherName
	in := indent + "\t"
	fmt.Fprintf(&e.b, "%s@%s {\n", indent, route.MatcherName)
	if len(m.Methods) > 0 {
		var ms []string
		for _, x := range m.Methods {
			ms = append(ms, e.arg(where, x))
		}
		if m.NegateMethods {
			e.line(in, append([]string{"not", "method"}, ms...)...)
		} else {
			e.line(in, append([]string{"method"}, ms...)...)
		}
	}
	for _, p := range m.Paths {
		e.line(in, "path", e.arg(where, p))
	}
	for _, p := range m.ExcludePaths {
		e.line(in, "not", "path", e.arg(where, p))
	}
	if m.PathRegexp != "" {
		e.line(in, "path_regexp", e.str(where, m.PathRegexp))
	}
	for _, p := range m.NotPathRegexps {
		e.line(in, "not", "path_regexp", e.str(where, p))
	}
	for _, k := range condition.SortedKeys(m.Headers) {
		e.line(in, "header", e.matchHeader(where, k), e.str(where, m.Headers[k]))
	}
	for _, h := range m.HeadersPresent {
		// Caddy requires "header <Field> *" to match presence (any value).
		e.line(in, "header", e.matchHeader(where, h), "*")
	}
	for _, h := range m.HeadersAbsent {
		e.line(in, "not", "header", e.matchHeader(where, h), "*")
	}
	for _, k := range condition.SortedKeys(m.HeaderRegexp) {
		e.line(in, "header_regexp", e.matchHeader(where, k), e.str(where, m.HeaderRegexp[k]))
	}
	for _, k := range condition.SortedKeys(m.NegateHeaderRegexp) {
		e.line(in, "not", "header_regexp", e.matchHeader(where, k), e.str(where, m.NegateHeaderRegexp[k]))
	}
	if m.Expression != "" {
		e.line(in, "expression", e.str(where, m.Expression))
	}
	fmt.Fprintf(&e.b, "%s}\n", indent)
}

var matchHeaderName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

func (e *cfEmitter) matchHeader(where, name string) string {
	if !matchHeaderName.MatchString(name) {
		e.fail(fmt.Errorf("%s: header name %q is not supported", where, name))
		return `""`
	}
	return name
}

// routeBlocks writes one route block per route; a route block keeps its
// handlers in the order written.
func (e *cfEmitter) routeBlocks(routes []*Route, indent string) {
	for _, route := range routes {
		if route.Matcher != nil && route.Matcher.HasConstraints() {
			fmt.Fprintf(&e.b, "\n%sroute @%s {\n", indent, route.MatcherName)
		} else {
			fmt.Fprintf(&e.b, "\n%sroute {\n", indent)
		}

		for _, h := range route.Handlers {
			e.handler(h, indent+"\t")
		}

		fmt.Fprintf(&e.b, "%s}\n", indent)
	}
}

func (e *cfEmitter) handler(h Handler, indent string) {
	in := indent + "\t"
	switch v := h.(type) {
	case FlowStateHandler:
		if v.BasePath == "" {
			e.line(indent, "flow_state")
		} else {
			e.line(indent, "flow_state", "{")
			e.line(indent+"\t", "base_path", e.arg("flow_state base_path", v.BasePath))
			e.line(indent, "}")
		}

	case PolicyHandler:
		shortName := moduleShortName(v.Module)
		where := fmt.Sprintf("policy %q", v.PolicyName)
		f := func(field string) string { return where + " " + field }
		switch shortName {
		case "verify_jwt":
			var cfg verifyJWTConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil && cfg.PolicyName != "" {
				e.line(indent, shortName, "{")
				if cfg.Algorithm != "" {
					e.line(in, "algorithm", e.arg(f("algorithm"), cfg.Algorithm))
				}
				if cfg.JWKSURI != "" {
					e.line(in, "jwks_uri", e.arg(f("jwks_uri"), cfg.JWKSURI))
				}
				if cfg.PublicKey != "" {
					e.line(in, "public_key", e.str(f("public_key"), cfg.PublicKey))
				}
				if cfg.Issuer != "" {
					e.line(in, "issuer", e.arg(f("issuer"), cfg.Issuer))
				}
				if cfg.Audience != "" {
					e.line(in, "audience", e.arg(f("audience"), cfg.Audience))
				}
				if cfg.IssuerRef != "" {
					e.line(in, "issuer_ref", e.arg(f("Issuer ref"), cfg.IssuerRef))
				}
				if cfg.AudienceRef != "" {
					e.line(in, "audience_ref", e.arg(f("Audience ref"), cfg.AudienceRef))
				}
				if cfg.Subject != "" {
					e.line(in, "subject", e.arg(f("Subject"), cfg.Subject))
				}
				if cfg.SubjectRef != "" {
					e.line(in, "subject_ref", e.arg(f("Subject ref"), cfg.SubjectRef))
				}
				for _, c := range cfg.Claims {
					where := f("Claim " + c.Name)
					toks := []string{"claim", e.arg(where, c.Name), e.arg(where, c.Type)}
					if c.Array {
						toks = append(toks, "array")
					}
					if c.Ref != "" {
						toks = append(toks, "ref", e.arg(where, c.Ref))
					} else {
						toks = append(toks, "value")
						for _, val := range c.Values {
							toks = append(toks, e.str(where, val))
						}
					}
					e.line(in, toks...)
				}
				e.line(in, "policy_name", e.arg(f("name"), cfg.PolicyName))
				e.line(indent, "}")
				return
			}
		case "raise_fault":
			var cfg raiseFaultConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil && cfg.StatusCode != 0 {
				e.line(indent, shortName, "{")
				e.line(in, "status_code", fmt.Sprint(cfg.StatusCode))
				if cfg.Body != "" {
					e.line(in, "body", e.str(f("payload"), cfg.Body))
				}
				e.line(indent, "}")
				return
			}
		case "js_callout":
			var cfg jsCalloutConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil && cfg.Source != "" {
				e.line(indent, shortName, e.first(f("name"), v.PolicyName), "{")
				// Source that no quoting can carry goes base64-encoded.
				if src, err := caddyfileToken(cfg.Source, false); err == nil {
					e.line(in, "source", src)
				} else {
					e.line(in, "source_base64", base64.StdEncoding.EncodeToString([]byte(cfg.Source)))
				}
				if cfg.TimeoutMs > 0 {
					e.line(in, "timeout_ms", fmt.Sprint(cfg.TimeoutMs))
				}
				e.line(indent, "}")
				return
			}
		case "spike_arrest":
			var cfg spikeArrestConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil && cfg.Rate != "" {
				e.line(indent, shortName, e.first(f("rate"), cfg.Rate))
				return
			}
		case "cors":
			var cfg corsConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil {
				e.line(indent, shortName, "{")
				list := func(name, field string, vals []string) {
					if len(vals) == 0 {
						return
					}
					toks := []string{name}
					for _, x := range vals {
						toks = append(toks, e.arg(f(field), x))
					}
					e.line(in, toks...)
				}
				list("allow_origins", "AllowOrigins", cfg.AllowOrigins)
				list("allow_methods", "AllowMethods", cfg.AllowMethods)
				list("allow_headers", "AllowHeaders", cfg.AllowHeaders)
				list("expose_headers", "ExposeHeaders", cfg.ExposeHeaders)
				if cfg.MaxAge > 0 {
					e.line(in, "max_age", fmt.Sprint(cfg.MaxAge))
				}
				if cfg.AllowCredentials {
					e.line(in, "allow_credentials", "true")
				}
				e.line(indent, "}")
				return
			}
		case "extract_vars":
			var cfg extractVariablesConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil {
				e.line(indent, shortName, "{")
				if cfg.Prefix != "" {
					e.line(in, "prefix", e.arg(f("VariablePrefix"), cfg.Prefix))
				}
				for _, k := range condition.SortedKeys(cfg.HeaderPatterns) {
					e.line(in, "header_pattern", e.header(f("Header name"), k), e.str(f("Header pattern"), cfg.HeaderPatterns[k]))
				}
				for _, p := range cfg.PathPatterns {
					e.line(in, "path_pattern", e.str(f("Variable pattern"), p))
				}
				for _, vp := range cfg.VariablePatterns {
					e.line(in, "variable_pattern", e.arg(f("Variable name"), vp.Variable), e.str(f("Variable pattern"), vp.Pattern))
				}
				e.line(indent, "}")
				return
			}
		case "quota":
			var cfg quotaConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil && cfg.Allow > 0 {
				e.line(indent, shortName, "{")
				e.line(in, "allow", fmt.Sprint(cfg.Allow))
				e.line(in, "interval", fmt.Sprint(cfg.Interval))
				if cfg.IdentifierRef != "" {
					e.line(in, "identifier_ref", e.arg(f("Identifier ref"), cfg.IdentifierRef))
				}
				if cfg.PolicyName != "" {
					e.line(in, "policy_name", e.arg(f("name"), cfg.PolicyName))
				}
				e.line(indent, "}")
				return
			}
		case "kvm":
			var cfg kvmConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil && (cfg.MapName != "" || len(cfg.Entries) > 0) {
				e.line(indent, shortName, "{")
				if cfg.MapName != "" {
					e.line(in, "map_name", e.arg(f("mapIdentifier"), cfg.MapName))
				}
				if cfg.CacheTTLSeconds > 0 {
					e.line(in, "cache_ttl_seconds", fmt.Sprint(cfg.CacheTTLSeconds))
				}
				for _, k := range condition.SortedKeys(cfg.Entries) {
					e.line(in, "entry", e.arg(f("Get assignTo"), k), e.str(f("entry value"), cfg.Entries[k]))
				}
				e.line(indent, "}")
				return
			}
		case "assign_message":
			var cfg assignMessageConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil {
				e.line(indent, shortName, "{")
				if cfg.Phase != "" && cfg.Phase != "request" {
					e.line(in, "phase", e.arg(f("phase"), cfg.Phase))
				}
				for _, k := range condition.SortedKeys(cfg.SetHeaders) {
					e.line(in, "set_header", e.header(f("Set Header name"), k), e.str(f("Set Header value"), cfg.SetHeaders[k]))
				}
				for _, k := range condition.SortedKeys(cfg.AddHeaders) {
					e.line(in, "add_header", e.header(f("Add Header name"), k), e.str(f("Add Header value"), cfg.AddHeaders[k]))
				}
				for _, h := range cfg.RemoveHeaders {
					e.line(in, "remove_header", e.header(f("Remove Header name"), h))
				}
				if cfg.SetBody != "" {
					e.line(in, "set_body", e.str(f("Payload"), cfg.SetBody))
				}
				e.line(indent, "}")
				return
			}
		case "service_callout":
			var cfg serviceCalloutConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil && cfg.TargetURL != "" {
				if cfg.WarnRequestHeaders {
					if !policyNamePattern.MatchString(v.PolicyName) {
						e.fail(fmt.Errorf("%s: invalid policy name", where))
						return
					}
					fmt.Fprintf(&e.b, "%s# WARNING: %s adds outbound request headers — not supported by service_callout module\n", indent, v.PolicyName)
				}
				e.line(indent, shortName, "{")
				e.line(in, "target_url", e.arg(f("URL"), cfg.TargetURL))
				if cfg.Method != "" {
					e.line(in, "method", e.arg(f("method"), cfg.Method))
				}
				if cfg.RequestBodyVar != "" {
					e.line(in, "request_body_var", e.arg(f("Request variable"), cfg.RequestBodyVar))
				}
				if cfg.ResponseVar != "" {
					e.line(in, "response_var", e.arg(f("Response"), cfg.ResponseVar))
				}
				if cfg.TimeoutSeconds > 0 {
					e.line(in, "timeout_seconds", fmt.Sprint(cfg.TimeoutSeconds))
				}
				if cfg.Audience != "" {
					e.line(in, "audience", e.arg(f("audience"), cfg.Audience))
				}
				e.line(indent, "}")
				return
			}
		case "verify_google_idtoken":
			var cfg verifyGoogleIDTokenConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil && cfg.PolicyName != "" {
				e.line(indent, shortName, "{")
				e.line(in, "policy_name", e.arg(f("name"), cfg.PolicyName))
				e.line(in, "audience", e.arg(f("Audience"), cfg.Audience))
				for _, email := range cfg.AllowedEmails {
					e.line(in, "allowed_emails", e.arg(f("AllowedEmails"), email))
				}
				e.line(indent, "}")
				return
			}
		case "verify_api_key":
			var cfg verifyAPIKeyConfig
			if err := json.Unmarshal(v.Config, &cfg); err == nil {
				e.line(indent, shortName, "{")
				if cfg.APIKeyRef != "" {
					e.line(in, "api_key_ref", e.arg(f("APIKey ref"), cfg.APIKeyRef))
				}
				if v.PolicyName != "" {
					e.line(in, "policy_name", e.arg(f("name"), v.PolicyName))
				}
				if cfg.BasePath != "" {
					e.line(in, "base_path", e.arg(f("base_path"), cfg.BasePath))
				}
				e.line(indent, "}")
				return
			}
		case "unknown", "":
			e.fail(fmt.Errorf("%s: no gateway module for this policy", where))
			return
		}
		if !moduleNamePattern.MatchString(shortName) {
			e.fail(fmt.Errorf("%s: invalid module %q", where, v.Module))
			return
		}
		e.line(indent, shortName, e.first(f("name"), v.PolicyName))

	case GoogleAuthHandler:
		header, err := idtokenbind.AuthHeader(v.Header)
		if err != nil {
			e.fail(fmt.Errorf("target Authentication HeaderName: %w", err))
			return
		}
		if header == idtokenbind.HeaderAuthorization {
			e.line(indent, "google_auth", e.first("target Audience", v.Audience))
			return
		}
		e.line(indent, "google_auth", e.first("target Audience", v.Audience), "{")
		e.line(in, "header", header)
		e.line(indent, "}")

	case RewriteHandler:
		if v.StripPathPrefix != "" {
			e.line(indent, "uri", "strip_prefix", e.arg("base path", v.StripPathPrefix))
		}

	case ReverseProxyHandler:
		if err := validUpstreamURL(v.Upstream); err != nil {
			e.fail(fmt.Errorf("target URL: %w", err))
			return
		}
		e.line(indent, "reverse_proxy", v.Upstream)

	case StaticResponseHandler:
		if v.Body == "" {
			e.line(indent, "respond", fmt.Sprint(v.StatusCode))
		} else {
			e.line(indent, "respond", e.first("response body", v.Body), fmt.Sprint(v.StatusCode))
		}

	case SubrouteHandler:
		e.routeBlocks(v.Routes, indent)

	case ConditionalHandler:
		e.line(indent, "when", e.first("step condition", v.Condition), "{")
		e.handler(v.Inner, in)
		e.line(indent, "}")

	default:
		e.fail(fmt.Errorf("unknown handler type %T", h))
	}
}

var moduleNamePattern = regexp.MustCompile(`^[a-z_]+$`)
