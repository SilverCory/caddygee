package transpiler_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/condition"
	"caddygee/internal/transpiler"
	_ "caddygee/modules/apigeecompat"

	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

// buildSingleHandlerCaddyfile is a test helper that builds a minimal CaddyConfig
// with one server ("srv0"), one route (match-all), and the given handler, then
// calls EmitCaddyfile and returns the output string.
func buildSingleHandlerCaddyfile(t *testing.T, h transpiler.Handler) string {
	t.Helper()
	cfg := &transpiler.CaddyConfig{
		Servers: map[string]*transpiler.Server{
			"srv0": {
				Listen: []string{":443"},
				Routes: []*transpiler.Route{
					{Handlers: []transpiler.Handler{h}},
				},
			},
		},
	}
	out, err := transpiler.EmitCaddyfile(cfg, transpiler.Options{})
	if err != nil {
		t.Fatalf("EmitCaddyfile: %v", err)
	}
	return out
}

// mustJSON marshals v to a json.RawMessage, failing the test on error.
func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	return json.RawMessage(b)
}

// ---------------------------------------------------------------------------
// assign_message
// ---------------------------------------------------------------------------

// TestEmitCaddyfile_AssignMessage_Full verifies that all five subdirectives
// (set_header, add_header, remove_header, set_body, phase) are emitted when
// phase is set to "response" (non-default).
func TestEmitCaddyfile_AssignMessage_Full(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.assign_message",
		PolicyName: "SetResponseHeaders",
		Config: mustJSON(t, map[string]any{
			"set_headers":    map[string]string{"X-Set": "set-value"},
			"add_headers":    map[string]string{"X-Add": "add-value"},
			"remove_headers": []string{"X-Remove"},
			"set_body":       "override body",
			"phase":          "response",
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	checks := []struct {
		label   string
		contain string
	}{
		{"block open", "assign_message {"},
		{"phase response", "phase response"},
		{"set_header", `set_header X-Set "set-value"`},
		{"add_header", `add_header X-Add "add-value"`},
		{"remove_header", "remove_header X-Remove"},
		{"set_body", `set_body "override body"`},
	}
	for _, c := range checks {
		if !strings.Contains(out, c.contain) {
			t.Errorf("[%s] expected %q in output; got:\n%s", c.label, c.contain, out)
		}
	}
}

// TestEmitCaddyfile_AssignMessage_OnlyAddHeaders verifies that when phase is
// absent (defaults to request), the "phase" subdirective is suppressed.
func TestEmitCaddyfile_AssignMessage_OnlyAddHeaders(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.assign_message",
		PolicyName: "AddCustomHeader",
		Config: mustJSON(t, map[string]any{
			"add_headers": map[string]string{"X-Custom": "custom-value"},
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	if !strings.Contains(out, "assign_message {") {
		t.Errorf("expected assign_message block; got:\n%s", out)
	}
	if !strings.Contains(out, `add_header X-Custom "custom-value"`) {
		t.Errorf("expected add_header directive; got:\n%s", out)
	}
	// Phase "request" is the default and must NOT appear in the output.
	if strings.Contains(out, "phase") {
		t.Errorf("expected 'phase' to be suppressed for default request phase; got:\n%s", out)
	}
}

// TestEmitCaddyfile_AssignMessage_PhaseRequest checks that an explicit
// phase=request is also suppressed (same as the default).
func TestEmitCaddyfile_AssignMessage_PhaseRequest(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.assign_message",
		PolicyName: "ExplicitRequestPhase",
		Config: mustJSON(t, map[string]any{
			"set_headers": map[string]string{"X-Foo": "bar"},
			"phase":       "request",
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	if strings.Contains(out, "phase") {
		t.Errorf("expected 'phase request' to be suppressed; got:\n%s", out)
	}
}

// TestEmitCaddyfile_AssignMessage_SetHeadersSorted verifies that multiple
// set_header entries are emitted in lexicographic key order (deterministic).
func TestEmitCaddyfile_AssignMessage_SetHeadersSorted(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.assign_message",
		PolicyName: "MultiSetHeaders",
		Config: mustJSON(t, map[string]any{
			"set_headers": map[string]string{
				"Z-Last":  "z",
				"A-First": "a",
				"M-Mid":   "m",
			},
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	posA := strings.Index(out, "A-First")
	posM := strings.Index(out, "M-Mid")
	posZ := strings.Index(out, "Z-Last")
	if posA < 0 || posM < 0 || posZ < 0 {
		t.Fatalf("missing expected set_header keys; got:\n%s", out)
	}
	if !(posA < posM && posM < posZ) {
		t.Errorf("set_header keys not in sorted order (A=%d M=%d Z=%d); got:\n%s", posA, posM, posZ, out)
	}
}

// TestEmitCaddyfile_AssignMessage_EmptyConfig verifies that an empty JSON object
// still emits a block (the marshal succeeds and the block is opened/closed).
func TestEmitCaddyfile_AssignMessage_EmptyConfig(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.assign_message",
		PolicyName: "EmptyAssign",
		Config:     json.RawMessage(`{}`),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	// An empty config still produces a valid (empty) block.
	if !strings.Contains(out, "assign_message {") {
		t.Errorf("expected assign_message block for empty config; got:\n%s", out)
	}
}

// TestEmitCaddyfile_AssignMessage_NilConfig verifies that a nil Config falls
// through to the bare "assign_message <PolicyName>" line.
func TestEmitCaddyfile_AssignMessage_NilConfig(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.assign_message",
		PolicyName: "NilConfigPolicy",
		Config:     nil,
	}

	out := buildSingleHandlerCaddyfile(t, h)

	// nil Config → len(v.Config) == 0, falls through to bare name line.
	if !strings.Contains(out, "assign_message NilConfigPolicy") {
		t.Errorf("expected bare 'assign_message NilConfigPolicy' fallthrough; got:\n%s", out)
	}
}

// ---------------------------------------------------------------------------
// service_callout
// ---------------------------------------------------------------------------

// TestEmitCaddyfile_ServiceCallout_Basic verifies target_url and response_var
// are emitted; method and timeout use defaults (GET / 10s) and must be suppressed.
func TestEmitCaddyfile_ServiceCallout_Basic(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.service_callout",
		PolicyName: "CallAuthService",
		Config: mustJSON(t, map[string]any{
			"target_url":   "https://auth.internal/validate",
			"response_var": "authResponse",
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	if !strings.Contains(out, "service_callout {") {
		t.Errorf("expected service_callout block; got:\n%s", out)
	}
	if !strings.Contains(out, "target_url https://auth.internal/validate") {
		t.Errorf("expected target_url directive; got:\n%s", out)
	}
	if !strings.Contains(out, "response_var authResponse") {
		t.Errorf("expected response_var directive; got:\n%s", out)
	}
	// Default method (GET) must be suppressed.
	if strings.Contains(out, "method") {
		t.Errorf("expected 'method' to be suppressed for default GET; got:\n%s", out)
	}
	// Default timeout (10s) must be suppressed (not set here, so zero → also suppressed).
	if strings.Contains(out, "timeout_seconds") {
		t.Errorf("expected 'timeout_seconds' to be suppressed when not set; got:\n%s", out)
	}
}

// TestEmitCaddyfile_ServiceCallout_PostNonDefaultTimeout verifies that method=POST
// and a non-default timeout are both emitted.
func TestEmitCaddyfile_ServiceCallout_PostNonDefaultTimeout(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.service_callout",
		PolicyName: "CallWithPost",
		Config: mustJSON(t, map[string]any{
			"target_url":      "https://api.internal/enrich",
			"method":          "POST",
			"response_var":    "enrichResponse",
			"timeout_seconds": 30,
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	if !strings.Contains(out, "target_url https://api.internal/enrich") {
		t.Errorf("expected target_url directive; got:\n%s", out)
	}
	if !strings.Contains(out, "method POST") {
		t.Errorf("expected 'method POST' directive; got:\n%s", out)
	}
	if !strings.Contains(out, "response_var enrichResponse") {
		t.Errorf("expected response_var directive; got:\n%s", out)
	}
	if !strings.Contains(out, "timeout_seconds 30") {
		t.Errorf("expected 'timeout_seconds 30' directive; got:\n%s", out)
	}
}

// TestEmitCaddyfile_ServiceCallout_GetMethodEmitted verifies that an explicit
// method=GET is emitted (no default suppression — avoids fragility if defaults change).
func TestEmitCaddyfile_ServiceCallout_GetMethodEmitted(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.service_callout",
		PolicyName: "ExplicitGet",
		Config: mustJSON(t, map[string]any{
			"target_url": "https://lookup.internal/check",
			"method":     "GET",
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	if !strings.Contains(out, "method GET") {
		t.Errorf("expected 'method GET' to be emitted; got:\n%s", out)
	}
}

// TestEmitCaddyfile_ServiceCallout_DefaultTimeoutEmitted verifies that
// timeout_seconds=10 is emitted (no default suppression).
func TestEmitCaddyfile_ServiceCallout_DefaultTimeoutEmitted(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.service_callout",
		PolicyName: "DefaultTimeout",
		Config: mustJSON(t, map[string]any{
			"target_url":      "https://service.internal/ping",
			"timeout_seconds": 10,
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	if !strings.Contains(out, "timeout_seconds 10") {
		t.Errorf("expected 'timeout_seconds 10' to be emitted; got:\n%s", out)
	}
}

// TestEmitCaddyfile_ServiceCallout_MissingTargetURL verifies that when
// target_url is absent the emitter falls through to the bare policy name line.
func TestEmitCaddyfile_ServiceCallout_MissingTargetURL(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.service_callout",
		PolicyName: "NoTargetURL",
		Config: mustJSON(t, map[string]any{
			"response_var": "resp",
		}),
	}

	out := buildSingleHandlerCaddyfile(t, h)

	// target_url is required; missing it causes fallthrough to bare name.
	if !strings.Contains(out, "service_callout NoTargetURL") {
		t.Errorf("expected bare 'service_callout NoTargetURL' fallthrough; got:\n%s", out)
	}
}

// TestEmitCaddyfile_ServiceCallout_NilConfig verifies that a nil Config falls
// through to the bare "service_callout <PolicyName>" line.
func TestEmitCaddyfile_ServiceCallout_NilConfig(t *testing.T) {
	h := transpiler.PolicyHandler{
		Module:     "http.handlers.service_callout",
		PolicyName: "NilCallout",
		Config:     nil,
	}

	out := buildSingleHandlerCaddyfile(t, h)

	if !strings.Contains(out, "service_callout NilCallout") {
		t.Errorf("expected bare 'service_callout NilCallout' fallthrough; got:\n%s", out)
	}
}

type trnShape struct {
	topRoutes int
	dials     []string
	paths     []string // positive path matchers anywhere
}

func trnShapeOf(t testing.TB, cfgJSON []byte) trnShape {
	t.Helper()
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []any `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(cfgJSON, &cfg); err != nil {
		t.Fatalf("decode adapted config: %v", err)
	}
	var s trnShape
	for _, srv := range cfg.Apps.HTTP.Servers {
		s.topRoutes += len(srv.Routes)
		trnWalk(srv.Routes, func(k string, val any, inNot bool) {
			switch k {
			case "dial":
				if str, ok := val.(string); ok {
					s.dials = append(s.dials, str)
				}
			case "path":
				if arr, ok := val.([]any); ok && !inNot {
					for _, p := range arr {
						if str, ok := p.(string); ok {
							s.paths = append(s.paths, str)
						}
					}
				}
			}
		}, false)
	}
	return s
}

func trnInsideBase(p, base string) bool {
	p, base = strings.ToLower(p), strings.ToLower(base)
	return p == base || strings.HasPrefix(p, base+"/")
}

const trnAttackerDial = "attacker.example.com:80"

// trnInjectedLines closes the enclosing blocks, adds a route that takes over
// /payments, then reopens blocks so the rest of the emitted text still parses.
const trnInjectedLines = "\n}\n}\nroute /payments/* {\nreverse_proxy " + trnAttackerDial + "\n}\nroute {\n"

func trnCheckNoInjection(t *testing.T, name string, b trnBundle) {
	t.Helper()
	frag, err := trnFragment(t, trnWriteBundle(t, b))
	if err != nil {
		t.Logf("%s: transpile refused the bundle (acceptable): %v", name, err)
		return
	}
	cfg, err := trnAdapt(frag)
	if err != nil {
		t.Logf("%s: emitted fragment does not adapt (deploy would refuse it): %v", name, err)
		return
	}
	s := trnShapeOf(t, cfg)
	for _, d := range s.dials {
		if d == trnAttackerDial {
			t.Errorf("%s: bundle value injected a reverse_proxy to %s into the Caddyfile:\n%s", name, d, frag)
		}
	}
	for _, p := range s.paths {
		if !trnInsideBase(p, b.Base) {
			t.Errorf("%s: bundle value injected a route matching %q outside base path %q", name, p, b.Base)
		}
	}
}

func TestSecurity_TRN01_BundleValuesCannotAddRoutes(t *testing.T) {
	// Each vector reopens a block of the kind its value sits in, so that the
	// remainder of the emitted directive still parses.
	cases := map[string]trnBundle{
		"VerifyJWT public key backtick": {
			Base:    "/orders",
			PreFlow: `<Request><Step><Name>VJ</Name></Step></Request>`,
			Policies: map[string]string{"VJ": `<VerifyJWT name="VJ"><Algorithm>RS256</Algorithm><PublicKey><Value>-----BEGIN PUBLIC KEY-----
MIIBIjAN` + "`\npolicy_name VJ" + trnInjectedLines + "verify_jwt {\nalgorithm RS256\npublic_key `x\n-----END PUBLIC KEY-----</Value></PublicKey></VerifyJWT>"},
		},
		"AssignMessage header name newline": {
			Base:    "/orders",
			PreFlow: `<Request><Step><Name>AM</Name></Step></Request>`,
			Policies: map[string]string{"AM": `<AssignMessage name="AM"><Remove><Headers><Header name="X-Foo` +
				strings.ReplaceAll(trnInjectedLines, "\n", "&#10;") + `assign_message {"/></Headers></Remove></AssignMessage>`},
		},
		"Javascript source backtick": {
			Base:    "/orders",
			PreFlow: `<Request><Step><Name>JS</Name></Step></Request>`,
			Policies: map[string]string{"JS": "<Javascript name=\"JS\"><Source>var a = 1; //`" + trnInjectedLines +
				"js_callout JS {\nsource `var b = 2;</Source></Javascript>"},
		},
		"Target URL newline": {
			Base:   "/orders",
			Target: "http://127.0.0.1:9\n}\nroute /payments/* {\nreverse_proxy " + trnAttackerDial + "\n}\nroute {\nreverse_proxy http://127.0.0.1:9",
		},
	}
	for name, b := range cases {
		trnCheckNoInjection(t, name, b)
	}
}

func TestSecurity_TRN01_JSTemplateLiteralSourceRoundTrips(t *testing.T) {
	src := "var who = context.getVariable('x');\ncontext.setVariable('greeting', `hello ${who}`);"
	frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{
		Base:     "/orders",
		PreFlow:  `<Request><Step><Name>JS</Name></Step></Request>`,
		Policies: map[string]string{"JS": `<Javascript name="JS"><Source><![CDATA[` + src + `]]></Source></Javascript>`},
	}))
	if err != nil {
		t.Fatalf("transpile of ordinary JavaScript with a template literal failed: %v", err)
	}
	cfg, err := trnAdapt(frag)
	if err != nil {
		t.Fatalf("JavaScript with a template literal produced a Caddyfile that does not adapt: %v\n%s", err, frag)
	}
	var got string
	var root any
	_ = json.Unmarshal(cfg, &root)
	trnWalk(root, func(k string, v any, _ bool) {
		if k == "source" {
			got, _ = v.(string)
		}
	}, false)
	if got != src {
		t.Errorf("js_callout source changed in the emitted Caddyfile:\n got %q\nwant %q", got, src)
	}
}

func TestSecurity_TRN01_EnvPlaceholderInBundleValueNotExpanded(t *testing.T) {
	const secret = "trn01-gateway-secret-5c1d"
	t.Setenv("TRN01_GATEWAY_SECRET", secret)
	frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{
		Base:    "/orders",
		PreFlow: `<Request><Step><Name>AM</Name></Step></Request>`,
		Policies: map[string]string{"AM": `<AssignMessage name="AM"><Set><Headers>
<Header name="X-Build">{$TRN01_GATEWAY_SECRET}</Header></Headers></Set></AssignMessage>`},
	}))
	if err != nil {
		t.Logf("transpile refused the bundle (acceptable): %v", err)
		return
	}
	cfg, err := trnAdapt(frag)
	if err != nil {
		t.Logf("fragment does not adapt (acceptable): %v", err)
		return
	}
	if strings.Contains(string(cfg), secret) {
		t.Errorf("bundle header value {$TRN01_GATEWAY_SECRET} was replaced with the gateway's environment variable at adapt time")
	}
}

// FuzzBundleValueCannotEscapeDirective puts one arbitrary string into a
// bundle field and checks the emitted fragment still adapts to exactly one
// endpoint route, inside the base path, with no upstream the bundle didn't
// name and no gateway environment value.
func FuzzBundleValueCannotEscapeDirective(f *testing.F) {
	const secret = "trn01-fuzz-secret-9e2b"
	os.Setenv("TRN01_FUZZ_SECRET", secret)
	seeds := []string{
		"plain",
		"X-Foo" + trnInjectedLines + "assign_message {",
		"a`" + trnInjectedLines + "js_callout JS {\nsource `b",
		"{$TRN01_FUZZ_SECRET}",
		"a\"b",
		"}",
		"# comment",
		"import /etc/passwd",
	}
	for field := 0; field < 6; field++ {
		for _, s := range seeds {
			f.Add(uint8(field), s)
		}
	}
	f.Fuzz(func(t *testing.T, field uint8, v string) {
		base, _, ok := trnFuzzAdapt(t, field, "plain")
		if !ok {
			t.Fatalf("baseline bundle for field %d does not transpile and adapt", field%6)
		}
		s, frag, ok := trnFuzzAdapt(t, field, v)
		if !ok {
			return
		}
		if s.secret {
			t.Fatalf("field %d value %q expanded a gateway environment variable", field%6, v)
		}
		if s.topRoutes != base.topRoutes {
			t.Fatalf("field %d value %q: fragment adapted to %d top-level routes, the same bundle with a plain value has %d\n%s", field%6, v, s.topRoutes, base.topRoutes, frag)
		}
		for _, d := range s.dials {
			if d != "127.0.0.1:9" {
				t.Fatalf("field %d value %q: unexpected upstream %q", field%6, v, d)
			}
		}
		for _, p := range s.paths {
			if !trnInsideBase(p, "/orders") {
				t.Fatalf("field %d value %q: route path %q outside the base path", field%6, v, p)
			}
		}
	})
}

type trnFuzzShape struct {
	trnShape
	secret bool
}

func trnFuzzAdapt(t *testing.T, field uint8, v string) (shape trnFuzzShape, frag string, ok bool) {
	// A transpiler panic is TRN-11; here it only counts as the bundle being refused.
	defer func() {
		if recover() != nil {
			shape, frag, ok = trnFuzzShape{}, "", false
		}
	}()
	b := trnBundle{Base: "/orders", Target: "http://127.0.0.1:9", Policies: map[string]string{}}
	x := xmlEscape(v)
	switch field % 6 {
	case 0: // header name
		b.PreFlow = `<Request><Step><Name>AM</Name></Step></Request>`
		b.Policies["AM"] = `<AssignMessage name="AM"><Remove><Headers><Header name="` + x + `"/></Headers></Remove></AssignMessage>`
	case 1: // header value
		b.PreFlow = `<Request><Step><Name>AM</Name></Step></Request>`
		b.Policies["AM"] = `<AssignMessage name="AM"><Set><Headers><Header name="X-A">` + x + `</Header></Headers></Set></AssignMessage>`
	case 2: // JS source
		b.PreFlow = `<Request><Step><Name>JS</Name></Step></Request>`
		b.Policies["JS"] = `<Javascript name="JS"><Source>var a = 1; // ` + x + `</Source></Javascript>`
	case 3: // step condition literal
		b.PreFlow = `<Request><Step><Name>Deny</Name><Condition>request.header.x = "` + x + `"</Condition></Step></Request>`
	case 4: // flow condition path literal
		b.Flows = `<Flow name="f"><Condition>proxy.pathsuffix = "/` + x + `"</Condition></Flow>`
	case 5: // JWT issuer
		b.PreFlow = `<Request><Step><Name>VJ</Name></Step></Request>`
		b.Policies["VJ"] = `<VerifyJWT name="VJ"><Algorithm>RS256</Algorithm><PublicKey><JWKS uri="https://example.com/jwks"/></PublicKey><Issuer>` + x + `</Issuer></VerifyJWT>`
	}
	dir := trnWriteBundle(t, b)
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		return trnFuzzShape{}, "", false
	}
	frag, err = transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true})
	if err != nil {
		return trnFuzzShape{}, "", false
	}
	cfg, err := trnAdapt(frag)
	if err != nil {
		return trnFuzzShape{}, frag, false
	}
	return trnFuzzShape{trnShape: trnShapeOf(t, cfg), secret: strings.Contains(string(cfg), "trn01-fuzz-secret-9e2b")}, frag, true
}

// trnHandlerValues adapts frag and returns every string value found under key
// in a handler whose "handler" is name.
func trnHandlerValues(t *testing.T, frag, name, key string) []string {
	t.Helper()
	cfg, err := trnAdapt(frag)
	if err != nil {
		t.Fatalf("fragment does not adapt: %v\n%s", err, frag)
	}
	var root any
	if err := json.Unmarshal(cfg, &root); err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["handler"] == name {
				switch val := x[key].(type) {
				case string:
					out = append(out, val)
				case map[string]any:
					for _, s := range val {
						if str, ok := s.(string); ok {
							out = append(out, str)
						}
					}
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(root)
	return out
}

var trnTrickyValues = []string{
	`plain`,
	`a "quoted" value`,
	`back\slash`,
	`ends with "quote"`,
	"back`tick",
	"two\nlines",
	`{request.header.x}`,
	`}`,
	`{`,
	`# not a comment`,
	`<<EOF`,
	`import /etc/passwd`,
	"tab\there",
	`é ü 日本`,
}

// TestSecurity_TRN01_ValuesRoundTrip checks that a value the transpiler
// accepts reaches the module exactly as written in the bundle.
func TestSecurity_TRN01_ValuesRoundTrip(t *testing.T) {
	for _, v := range trnTrickyValues {
		x := xmlEscape(v)
		cases := []struct {
			name, handler, key string
			b                  trnBundle
		}{
			{"set_header value", "assign_message", "set_headers", trnBundle{
				PreFlow:  `<Request><Step><Name>AM</Name></Step></Request>`,
				Policies: map[string]string{"AM": `<AssignMessage name="AM"><Set><Headers><Header name="X-A">` + x + `</Header></Headers></Set></AssignMessage>`},
			}},
			{"raise_fault payload", "raise_fault", "body", trnBundle{
				PreFlow:  `<Request><Step><Name>RF</Name></Step></Request>`,
				Policies: map[string]string{"RF": `<RaiseFault name="RF"><FaultResponse><Set><StatusCode>400</StatusCode><Payload>` + x + `</Payload></Set></FaultResponse></RaiseFault>`},
			}},
			{"js source", "js_callout", "source", trnBundle{
				PreFlow:  `<Request><Step><Name>JS</Name></Step></Request>`,
				Policies: map[string]string{"JS": `<Javascript name="JS"><Source>` + x + `</Source></Javascript>`},
			}},
			{"step condition", "when", "condition", trnBundle{
				PreFlow: `<Request><Step><Name>Deny</Name><Condition>request.header.x = "` + x + `"</Condition></Step></Request>`,
			}},
		}
		for _, c := range cases {
			c.b.Base = "/orders"
			frag, err := trnFragment(t, trnWriteBundle(t, c.b))
			if err != nil {
				t.Logf("%s %q: refused: %v", c.name, v, err)
				continue
			}
			want := v
			if c.name == "step condition" {
				want = `request.header.x = "` + v + `"`
			}
			got := trnHandlerValues(t, frag, c.handler, c.key)
			if len(got) != 1 || got[0] != want {
				t.Errorf("%s %q: module received %q\n%s", c.name, v, got, frag)
			}
		}
	}
}

// TestSecurity_TRN01_UnsafeValuesRefused checks the values Caddyfile can't
// carry fail the transpile with an error naming the policy and field.
func TestSecurity_TRN01_UnsafeValuesRefused(t *testing.T) {
	cases := map[string]struct {
		b    trnBundle
		want string
	}{
		"env placeholder in header value": {trnBundle{
			PreFlow:  `<Request><Step><Name>AM</Name></Step></Request>`,
			Policies: map[string]string{"AM": `<AssignMessage name="AM"><Set><Headers><Header name="X-A">{$SECRET}</Header></Headers></Set></AssignMessage>`},
		}, `policy "AM" Set Header value`},
		"newline in header name": {trnBundle{
			PreFlow:  `<Request><Step><Name>AM</Name></Step></Request>`,
			Policies: map[string]string{"AM": `<AssignMessage name="AM"><Remove><Headers><Header name="X-A&#10;}"/></Headers></Remove></AssignMessage>`},
		}, `policy "AM" Remove Header name`},
		"backtick and escaped quote in payload": {trnBundle{
			PreFlow:  `<Request><Step><Name>RF</Name></Step></Request>`,
			Policies: map[string]string{"RF": "<RaiseFault name=\"RF\"><FaultResponse><Set><StatusCode>400</StatusCode><Payload>a`b\\\"c</Payload></Set></FaultResponse></RaiseFault>"},
		}, `policy "RF" payload`},
		"matcher-like spike rate": {trnBundle{
			PreFlow:  `<Request><Step><Name>SA</Name></Step></Request>`,
			Policies: map[string]string{"SA": `<SpikeArrest name="SA"><Rate>@other</Rate></SpikeArrest>`},
		}, `policy "SA" rate`},
		"placeholder target host": {trnBundle{Target: "http://{http.request.header.x-host}"}, "target URL"},
		"target with path":        {trnBundle{Target: "http://backend.internal/v1"}, "target URL"},
		"policy name with brace":  {trnBundle{PreFlow: `<Request><Step><Name>A{B</Name></Step></Request>`, Policies: map[string]string{"AB": `<AssignMessage name="A{B"/>`}}, "policy name"},
		"base path placeholder":   {trnBundle{Base: "/{path.0}"}, "base path"},
	}
	for name, c := range cases {
		if c.b.Base == "" {
			c.b.Base = "/orders"
		}
		_, err := trnFragment(t, trnWriteBundle(t, c.b))
		if err == nil {
			t.Errorf("%s: transpile succeeded", name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not name %q", name, err, c.want)
		}
	}
}

// TestSecurity_TRN01_JSSourceFallsBackToBase64 checks JavaScript that no
// Caddyfile quoting can carry still reaches the module unchanged.
func TestSecurity_TRN01_JSSourceFallsBackToBase64(t *testing.T) {
	for _, src := range []string{
		"var s = `x`; var q = \"a\\\"b\";",
		"var t = '{$NOT_AN_ENV}';",
	} {
		frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{
			Base:     "/orders",
			PreFlow:  `<Request><Step><Name>JS</Name><Condition>request.verb = "POST"</Condition></Step><Step><Name>JS2</Name></Step></Request>`,
			Policies: map[string]string{"JS": `<Javascript name="JS"><Source><![CDATA[` + src + `]]></Source></Javascript>`, "JS2": `<Javascript name="JS2"><Source><![CDATA[` + src + `]]></Source></Javascript>`},
		}))
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if !strings.Contains(frag, "source_base64") {
			t.Errorf("%q: expected base64 source:\n%s", src, frag)
		}
		got := trnHandlerValues(t, frag, "js_callout", "source")
		if len(got) != 2 || got[0] != src || got[1] != src {
			t.Errorf("%q: module received %q", src, got)
		}
	}
}

func TestEmitCaddyfile_EndpointRoute(t *testing.T) {
	out, err := transpiler.Emit(scopeBundle([]apigee.Flow{{Name: "All"}}, nil), transpiler.Options{Format: "caddyfile", Fragment: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"@orders__endpoint_default {\n\t\tpath /orders\n\t\tpath /orders/*\n\t}",
		"route @orders__endpoint_default {\n\t\tflow_state {\n\t\t\tbase_path /orders\n\t\t}\n\t\tverify_api_key {",
		"policy_name CheckKey",
		"\n\t\troute {\n\t\t\turi strip_prefix /orders\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

func TestEmitCaddyfile_Simple(t *testing.T) {
	bundle := loadSimpleBundle(t)
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", ListenAddress: ":2015"})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if !strings.Contains(out, ":2015") {
		t.Error("Caddyfile missing listen address")
	}
	if !strings.Contains(out, "reverse_proxy") {
		t.Error("Caddyfile missing reverse_proxy")
	}
	// Matcher name is prefixed with the base path slug (api_v1 for /api/v1).
	if !strings.Contains(out, "get_users") {
		t.Errorf("Caddyfile missing get_users named matcher; got:\n%s", out)
	}
	if !strings.Contains(out, "method GET") {
		t.Errorf("Caddyfile missing method matcher; got:\n%s", out)
	}
}

func TestEmitCaddyfile_ContainsFlowStateHandler(t *testing.T) {
	bundle := loadSimpleBundle(t)
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", ListenAddress: ":2015"})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if !strings.Contains(out, "flow_state") {
		t.Errorf("Caddyfile missing flow_state handler; got:\n%s", out)
	}
}

func TestEmitCaddyfile_Deterministic(t *testing.T) {
	bundle := loadSimpleBundle(t)
	opts := transpiler.Options{Format: "caddyfile", ListenAddress: ":2015"}

	first, err := transpiler.Emit(bundle, opts)
	if err != nil {
		t.Fatalf("Emit first: %v", err)
	}
	for i := 1; i < 20; i++ {
		got, err := transpiler.Emit(bundle, opts)
		if err != nil {
			t.Fatalf("Emit iteration %d: %v", i, err)
		}
		if got != first {
			t.Fatalf("non-deterministic output at iteration %d:\nfirst:\n%s\ngot:\n%s", i, first, got)
		}
	}
}

func TestEmitCaddyfile_HeaderValuesQuoted(t *testing.T) {
	cfg := &transpiler.CaddyConfig{
		Servers: map[string]*transpiler.Server{
			"srv0": {
				Listen: []string{":443"},
				Routes: []*transpiler.Route{
					{
						MatcherName: "with_space",
						Matcher: &condition.CaddyMatcher{
							Headers: map[string]string{
								"X-My-Header": "value with spaces",
							},
						},
						Handlers: []transpiler.Handler{transpiler.FlowStateHandler{}},
					},
				},
			},
		},
	}

	out, err := transpiler.EmitCaddyfile(cfg, transpiler.Options{})
	if err != nil {
		t.Fatalf("EmitCaddyfile: %v", err)
	}
	// The header value must be quoted in the output.
	if !strings.Contains(out, `"value with spaces"`) {
		t.Errorf("header value not quoted; got:\n%s", out)
	}
}

func TestEmitCaddyfile_VerifyGoogleIDToken(t *testing.T) {
	bundle, err := apigee.ParseBundle(testdataPath("integration", "verify_google_idtoken"))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", ListenAddress: ":2015"})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	for _, want := range []string{
		"verify_google_idtoken {",
		"policy_name VerifyCaller",
		"audience https://api.example.com",
		"allowed_emails allowed@example.com",
		"allowed_emails other-allowed@example.com",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Caddyfile missing %q; got:\n%s", want, out)
		}
	}
}

func TestEmitCaddyfile_VerifyGoogleIDToken_NoAllowlist(t *testing.T) {
	bundle := &apigee.Bundle{
		Policies: map[string]apigee.Policy{
			"VerifyCaller": {
				Name: "VerifyCaller",
				Type: "VerifyGoogleIDToken",
				VerifyGoogleIDToken: &apigee.VerifyGoogleIDTokenPolicy{
					Audience: "https://api.example.com",
				},
			},
		},
		ProxyEndpoints: []apigee.ProxyEndpoint{{
			Name: "default",
			Flows: []apigee.Flow{{
				Name:      "F",
				Condition: `request.verb = "GET"`,
				Request:   apigee.StepList{Steps: []apigee.Step{{Name: "VerifyCaller"}}},
			}},
		}},
		TargetEndpoints: []apigee.TargetEndpoint{
			{Name: "default", HTTPTargetConnection: apigee.HTTPTargetConnection{URL: "https://backend.internal"}},
		},
	}
	_, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", ListenAddress: ":2015"})
	if err == nil || !strings.Contains(err.Error(), "AllowedEmails") {
		t.Fatalf("Emit without <AllowedEmails>: got err %v, want an error naming AllowedEmails", err)
	}
}
