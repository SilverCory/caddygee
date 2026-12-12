package transpiler_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	"caddygee/internal/apigee"
	"caddygee/internal/securitytest"
	"caddygee/internal/transpiler"
	_ "caddygee/modules/apigeecompat"
)

// trnDeny stands in for an authentication policy: it rejects every request it runs on.
const trnDeny = `<RaiseFault name="Deny"><FaultResponse><Set><StatusCode>401</StatusCode><Payload>trn-denied</Payload></Set></FaultResponse></RaiseFault>`

const trnDenyStep = `<Request><Step><Name>Deny</Name></Step></Request>`

// trnBundle describes one Apigee proxy bundle written by trnWriteBundle.
type trnBundle struct {
	Base      string
	PreFlow   string // inner XML of <PreFlow>
	PostFlow  string // inner XML of <PostFlow>
	Flows     string // inner XML of <Flows>
	Target    string // upstream URL
	TargetXML string // inner XML of <TargetEndpoint> before HTTPTargetConnection
	Policies  map[string]string
}

func trnWriteBundle(t testing.TB, b trnBundle) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "apiproxy")
	if b.Target == "" {
		b.Target = "http://127.0.0.1:9"
	}
	files := map[string]string{
		"proxies/default.xml": `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>` + b.Base + `</BasePath></HTTPProxyConnection>
<PreFlow>` + b.PreFlow + `</PreFlow>
<Flows>` + b.Flows + `</Flows>
<PostFlow>` + b.PostFlow + `</PostFlow>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
		"targets/default.xml": `<TargetEndpoint name="default">` + b.TargetXML +
			`<HTTPTargetConnection><URL>` + b.Target + `</URL></HTTPTargetConnection></TargetEndpoint>`,
		"policies/Deny.xml": trnDeny,
	}
	for name, body := range b.Policies {
		files["policies/"+name+".xml"] = body
	}
	for p, body := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// trnFragment transpiles a bundle dir to a Caddyfile fragment. A transpile
// error is returned rather than failing, because refusing a bundle is an
// acceptable fix for most findings.
func trnFragment(t testing.TB, dir string) (string, error) {
	t.Helper()
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		return "", err
	}
	return transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true})
}

func trnSite(port, body string) string {
	return "{\n\tadmin off\n\tauto_https off\n}\n:" + port + " {\n" + body + "\n}\n"
}

// trnAdapt adapts a site body (fragments) to Caddy JSON.
func trnAdapt(body string) ([]byte, error) {
	out, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(trnSite("1", body)), nil)
	return out, err
}

func trnFreePort(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

var trnCaddyMu sync.Mutex

// trnLoad runs Caddy in-process with cfgJSON until the test ends.
func trnLoad(t *testing.T, cfgJSON []byte) {
	t.Helper()
	trnCaddyMu.Lock()
	if err := caddy.Load(cfgJSON, true); err != nil {
		trnCaddyMu.Unlock()
		t.Fatalf("caddy.Load: %v", err)
	}
	t.Cleanup(func() {
		_ = caddy.Stop()
		trnCaddyMu.Unlock()
	})
}

// trnServe runs the given fragments in one site block, as the deploy server
// merges them, and returns the base URL.
func trnServe(t *testing.T, fragments ...string) string {
	t.Helper()
	port := trnFreePort(t)
	cfg, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(trnSite(port, strings.Join(fragments, "\n"))), nil)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	trnLoad(t, cfg)
	return "http://127.0.0.1:" + port
}

// trnBackend is an upstream that records what reached it.
type trnBackend struct {
	*httptest.Server
	mu   sync.Mutex
	hits []string
}

func newTRNBackend(t *testing.T, name string) *trnBackend {
	b := &trnBackend{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.hits = append(b.hits, r.Method+" "+r.URL.Path)
		b.mu.Unlock()
		fmt.Fprintf(w, "%s saw %s %s x-post=%q", name, r.Method, r.URL.Path, r.Header.Get("X-Post"))
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *trnBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.hits)
}

func trnDo(t *testing.T, method, url string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// trnServeBundle transpiles b and serves it; a transpile error skips the
// behavioural check because refusing the bundle is an acceptable fix.
func trnServeBundle(t *testing.T, b trnBundle) (string, bool) {
	t.Helper()
	frag, err := trnFragment(t, trnWriteBundle(t, b))
	if err != nil {
		t.Logf("transpile refused the bundle (acceptable): %v", err)
		return "", false
	}
	return trnServe(t, frag), true
}

// --- JSON walking helpers ---

func trnWalk(v any, fn func(key string, val any, inNot bool), inNot bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			fn(k, val, inNot)
			trnWalk(val, fn, inNot || k == "not")
		}
	case []any:
		for _, e := range x {
			trnWalk(e, fn, inNot)
		}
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

// ---------------------------------------------------------------------------
// TRN-01: Caddyfile injection from bundle values
// ---------------------------------------------------------------------------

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
	securitytest.Open(t, "TRN-01")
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
	securitytest.Open(t, "TRN-01")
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
	securitytest.Open(t, "TRN-01")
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
	securitytest.Open(f, "TRN-01")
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

func xmlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '&':
			b.WriteString("&amp;")
		case r == '"':
			b.WriteString("&quot;")
		case r == '\n' || r == '\r' || r == '\t':
			fmt.Fprintf(&b, "&#%d;", r)
		case r < 0x20 || r == 0xFFFE || r == 0xFFFF || (r >= 0xD800 && r <= 0xDFFF):
			// not representable in XML 1.0
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// TRN-02: unsupported policies silently dropped
// ---------------------------------------------------------------------------

func TestSecurity_TRN02_UnsupportedOrMissingPolicyFailsTranspile(t *testing.T) {
	securitytest.Open(t, "TRN-02")
	cases := map[string]string{
		"OAuthV2":              `<OAuthV2 name="P"><Operation>VerifyAccessToken</Operation></OAuthV2>`,
		"BasicAuthentication":  `<BasicAuthentication name="P"><Operation>Decode</Operation></BasicAuthentication>`,
		"AccessControl":        `<AccessControl name="P"><IPRules noRuleMatchAction="DENY"><MatchRule action="ALLOW"><SourceAddress mask="32">10.0.0.1</SourceAddress></MatchRule></IPRules></AccessControl>`,
		"JSONThreatProtection": `<JSONThreatProtection name="P"><ContainerDepth>5</ContainerDepth></JSONThreatProtection>`,
		"missing policy file":  "",
	}
	for name, xml := range cases {
		b := trnBundle{Base: "/orders", Policies: map[string]string{}}
		for _, cond := range []string{"", `<Condition>request.verb = "POST"</Condition>`} {
			b.PreFlow = `<Request><Step><Name>P</Name>` + cond + `</Step></Request>`
			if xml != "" {
				b.Policies["P"] = xml
			}
			frag, err := trnFragment(t, trnWriteBundle(t, b))
			if err == nil {
				t.Errorf("%s (condition %q): transpile succeeded and dropped the policy:\n%s", name, cond, frag)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// TRN-03: untranslatable flow conditions
// ---------------------------------------------------------------------------

func trnFindRoute(routes []*transpiler.Route, name string) *transpiler.Route {
	for _, r := range routes {
		if r.MatcherName == name {
			return r
		}
		for _, h := range r.Handlers {
			// SubrouteHandler only exists once KNOWN-01 is fixed; reach it by reflection.
			if f := reflect.ValueOf(h).FieldByName("Routes"); f.IsValid() {
				if found := trnFindRoute(f.Interface().([]*transpiler.Route), name); found != nil {
					return found
				}
			}
		}
	}
	return nil
}

func TestSecurity_TRN03_UntranslatableFlowConditionRefused(t *testing.T) {
	securitytest.Open(t, "TRN-03")
	conds := []string{
		`proxy.pathsuffix JavaRegex "^/public/.*"`,
		`proxy.pathsuffix ~~ "^/public/.*"`,
		`request.verb = "GET" &amp;&amp; proxy.pathsuffix MatchesPath "/public/**"`,
		`request.queryparam.debug = "true"`,
		`NOT (request.verb = "POST")`,
		`(request.verb = "POST") or (request.verb = "DELETE")`,
		`request.verb = "GET" and request.queryparam.admin = "1"`,
		`request.path MatchesPath "/orders/admin/**"`,
		`request.header.x-role != "admin"`,
	}
	for _, c := range conds {
		dir := trnWriteBundle(t, trnBundle{
			Base:  "/orders",
			Flows: `<Flow name="flowundertest"><Condition>` + c + `</Condition></Flow>`,
		})
		bundle, err := apigee.ParseBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := transpiler.Transpile(bundle, transpiler.Options{})
		if err != nil {
			continue // refusing is the fix
		}
		var routes []*transpiler.Route
		for _, s := range cfg.Servers {
			routes = append(routes, s.Routes...)
		}
		r := trnFindRoute(routes, "orders_flowundertest")
		if r == nil {
			t.Errorf("%s: flow route not found", c)
			continue
		}
		if r.Matcher == nil {
			t.Errorf("%s: flow emitted with no matcher, so it matches every request", c)
			continue
		}
		if len(r.Matcher.Unsupported) > 0 {
			t.Errorf("%s: transpile succeeded although part of the condition was dropped: %v", c, r.Matcher.Unsupported)
		}
	}
}

func TestSecurity_TRN03_DroppedORBranchDoesNotBypassFlow(t *testing.T) {
	securitytest.Open(t, "TRN-03")
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:   "/orders",
		Target: be.URL,
		Flows: `<Flow name="write"><Condition>(request.verb = "POST") or (request.verb = "DELETE")</Condition>` + trnDenyStep + `</Flow>
<Flow name="read"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition></Flow>`,
	})
	if !ok {
		return
	}
	if code, body := trnDo(t, "DELETE", url+"/orders/x", nil); code != http.StatusUnauthorized {
		t.Errorf("DELETE /orders/x skipped the write flow's auth step: %d %s", code, body)
	}
}

// ---------------------------------------------------------------------------
// TRN-04: MatchesPath glob semantics
// ---------------------------------------------------------------------------

func TestSecurity_TRN04_DoubleStarFlowCoversDeepPaths(t *testing.T) {
	securitytest.Open(t, "TRN-04")
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:     "/orders",
		Target:   be.URL,
		Flows:    `<Flow name="admin"><Condition>proxy.pathsuffix MatchesPath "/admin/**"</Condition>` + trnDenyStep + `</Flow>`,
		PostFlow: `<Request><Step><Name>Tag</Name></Step></Request>`,
		Policies: map[string]string{"Tag": `<AssignMessage name="Tag"><Set><Headers><Header name="X-Post">1</Header></Headers></Set></AssignMessage>`},
	})
	if !ok {
		return
	}
	for _, p := range []string{"/orders/admin/x", "/orders/admin/x/y", "/orders/admin/users/42/delete"} {
		if code, body := trnDo(t, "GET", url+p, nil); code != http.StatusUnauthorized {
			t.Errorf("GET %s bypassed the /admin/** flow: %d %s", p, code, body)
		}
	}
}

func TestSecurity_TRN04_SingleStarFlowDoesNotCoverDeepPaths(t *testing.T) {
	securitytest.Open(t, "TRN-04")
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:   "/orders",
		Target: be.URL,
		Flows: `<Flow name="item"><Condition>proxy.pathsuffix MatchesPath "/items/*"</Condition></Flow>
<Flow name="rest"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition>` + trnDenyStep + `</Flow>`,
	})
	if !ok {
		return
	}
	if code, body := trnDo(t, "GET", url+"/orders/items/1/secret", nil); code != http.StatusUnauthorized {
		t.Errorf("GET /orders/items/1/secret was taken by the single-segment /items/* flow: %d %s", code, body)
	}
}

// ---------------------------------------------------------------------------
// TRN-05: negated conditions
// ---------------------------------------------------------------------------

func TestSecurity_TRN05_NotPathExclusionHonoursBasePath(t *testing.T) {
	securitytest.Open(t, "TRN-05")
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:   "/orders",
		Target: be.URL,
		Flows: `<Flow name="public"><Condition>NOT (proxy.pathsuffix MatchesPath "/admin/**")</Condition></Flow>
<Flow name="admin"><Condition>proxy.pathsuffix MatchesPath "/admin/**"</Condition>` + trnDenyStep + `</Flow>`,
	})
	if !ok {
		return
	}
	if code, body := trnDo(t, "GET", url+"/orders/admin/x", nil); code != http.StatusUnauthorized {
		t.Errorf("GET /orders/admin/x matched the public flow despite NOT /admin/**: %d %s", code, body)
	}
}

func TestSecurity_TRN05_PositiveAndNegatedMethodsNotMerged(t *testing.T) {
	securitytest.Open(t, "TRN-05")
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:   "/orders",
		Target: be.URL,
		Flows: `<Flow name="w"><Condition>request.verb = "POST" and NOT (request.verb ~~ "^(OPTIONS)$")</Condition>` + trnDenyStep + `</Flow>
<Flow name="rest"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition></Flow>`,
	})
	if !ok {
		return
	}
	if code, body := trnDo(t, "POST", url+"/orders/x", nil); code != http.StatusUnauthorized {
		t.Errorf("POST /orders/x skipped the POST-only flow: %d %s", code, body)
	}
	if code, body := trnDo(t, "GET", url+"/orders/x", nil); code == http.StatusUnauthorized {
		t.Errorf("GET /orders/x was caught by the POST-only flow: %d %s", code, body)
	}
}

func TestSecurity_TRN05_JSONKeepsNegatedMethodsWithExcludedPaths(t *testing.T) {
	securitytest.Open(t, "TRN-05")
	dir := trnWriteBundle(t, trnBundle{
		Base:  "/orders",
		Flows: `<Flow name="ro"><Condition>NOT (request.verb ~~ "^(POST|DELETE)$") and NOT (proxy.pathsuffix MatchesPath "/admin/**")</Condition></Flow>`,
	})
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "json"})
	if err != nil {
		return
	}
	var root any
	_ = json.Unmarshal([]byte(out), &root)
	negMethod, negPath := false, false
	trnWalk(root, func(k string, v any, inNot bool) {
		if inNot && k == "method" {
			negMethod = true
		}
		if inNot && k == "path" {
			if arr, ok := v.([]any); ok {
				for _, p := range arr {
					if s, _ := p.(string); strings.HasPrefix(s, "/orders/") {
						negPath = true
					}
				}
			}
		}
	}, false)
	if !negMethod {
		t.Errorf("JSON output dropped the negated method matcher (POST|DELETE)")
	}
	if !negPath {
		t.Errorf("JSON output's negated path is not under the base path /orders")
	}
}

// ---------------------------------------------------------------------------
// TRN-07: policies outside the ProxyEndpoint request flows
// ---------------------------------------------------------------------------

func TestSecurity_TRN07_PostFlowRunsOnFlowMatchedRequests(t *testing.T) {
	securitytest.Open(t, "TRN-07")
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:     "/orders",
		Target:   be.URL,
		Flows:    `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
		PostFlow: `<Request><Step><Name>Tag</Name></Step></Request>`,
		Policies: map[string]string{"Tag": `<AssignMessage name="Tag"><Set><Headers><Header name="X-Post">ran</Header></Headers></Set></AssignMessage>`},
	})
	if !ok {
		return
	}
	if _, body := trnDo(t, "GET", url+"/orders/x", nil); !strings.Contains(body, `x-post="ran"`) {
		t.Errorf("PostFlow request step did not run on a request a flow handled: backend saw %s", body)
	}
}

func TestSecurity_TRN07_StepsOutsideProxyRequestFlowsNotDropped(t *testing.T) {
	securitytest.Open(t, "TRN-07")
	key := `<VerifyAPIKey name="Key"><APIKey ref="request.header.x-api-key"/></VerifyAPIKey>`
	strip := `<AssignMessage name="Strip"><AssignTo type="response"/><Remove><Headers><Header name="X-Internal-Secret"/></Headers></Remove></AssignMessage>`
	cases := map[string]trnBundle{
		"TargetEndpoint PreFlow":          {TargetXML: `<PreFlow><Request><Step><Name>Key</Name></Step></Request></PreFlow>`},
		"TargetEndpoint Flow":             {TargetXML: `<Flows><Flow name="t"><Request><Step><Name>Key</Name></Step></Request></Flow></Flows>`},
		"ProxyEndpoint PreFlow Response":  {PreFlow: `<Response><Step><Name>Strip</Name></Step></Response>`},
		"ProxyEndpoint PostFlow Response": {PostFlow: `<Response><Step><Name>Strip</Name></Step></Response>`},
	}
	for name, b := range cases {
		b.Base = "/orders"
		b.Flows = `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`
		b.Policies = map[string]string{"Key": key, "Strip": strip}
		frag, err := trnFragment(t, trnWriteBundle(t, b))
		if err != nil {
			continue // refusing is acceptable
		}
		want := "verify_api_key"
		if strings.Contains(name, "Response") {
			want = "remove_header X-Internal-Secret"
		}
		if !strings.Contains(frag, want) {
			t.Errorf("%s: step silently dropped (no %q in fragment):\n%s", name, want, frag)
		}
	}
}

func TestSecurity_TRN07_AssignToResponseKeepsResponsePhase(t *testing.T) {
	securitytest.Open(t, "TRN-07")
	frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{
		Base:     "/orders",
		Flows:    `<Flow name="get"><Condition>request.verb = "GET"</Condition><Request><Step><Name>Strip</Name></Step></Request></Flow>`,
		Policies: map[string]string{"Strip": `<AssignMessage name="Strip"><AssignTo type="response"/><Remove><Headers><Header name="X-Internal-Secret"/></Headers></Remove></AssignMessage>`},
	}))
	if err != nil {
		return
	}
	if !strings.Contains(frag, "phase response") {
		t.Errorf("AssignMessage with AssignTo type=\"response\" was emitted for the request phase:\n%s", frag)
	}
}

// ---------------------------------------------------------------------------
// TRN-08: unmatched requests fall through to other tenants
// ---------------------------------------------------------------------------

func TestSecurity_TRN08_UnmatchedRequestDoesNotReachOtherTenant(t *testing.T) {
	securitytest.Open(t, "TRN-08")
	victim := newTRNBackend(t, "victim")
	other := newTRNBackend(t, "other")
	vf, err := trnFragment(t, trnWriteBundle(t, trnBundle{
		Base: "/payments", Target: victim.URL,
		Flows: `<Flow name="list"><Condition>request.verb = "GET"</Condition></Flow>`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	of, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/", Target: other.URL}))
	if err != nil {
		t.Logf("transpile refused a / base path (acceptable): %v", err)
		of = ""
	}
	url := trnServe(t, vf, of)
	code, body := trnDo(t, "POST", url+"/payments/charge", map[string]string{"X-Api-Key": "victim-key"})
	if other.count() > 0 {
		t.Errorf("POST /payments/charge (no victim flow matched) reached another tenant's backend: %d %s", code, body)
	}
}

// ---------------------------------------------------------------------------
// KNOWN-01: PreFlow policies never run / are unscoped
// ---------------------------------------------------------------------------

func trnKnown01Bundles(t *testing.T, orders, payments string) (*apigee.Bundle, *apigee.Bundle) {
	o, err := apigee.ParseBundle(trnWriteBundle(t, trnBundle{
		Base: "/orders", Target: orders,
		PreFlow: trnDenyStep,
		Flows:   `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	p, err := apigee.ParseBundle(trnWriteBundle(t, trnBundle{
		Base: "/payments", Target: payments,
		Flows: `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return o, p
}

func trnKnown01Check(t *testing.T, url string, orders, payments *trnBackend) {
	t.Helper()
	if code, body := trnDo(t, "GET", url+"/orders/x", nil); code != http.StatusUnauthorized || orders.count() > 0 {
		t.Errorf("PreFlow auth step did not run before the flow: GET /orders/x -> %d %s", code, body)
	}
	if code, body := trnDo(t, "GET", url+"/payments/x", nil); code != http.StatusOK || payments.count() == 0 {
		t.Errorf("/orders PreFlow applied to another proxy: GET /payments/x -> %d %s", code, body)
	}
}

func TestSecurity_KNOWN01_PreFlowRunsAndIsScopedCaddyfile(t *testing.T) {
	securitytest.Open(t, "KNOWN-01")
	orders, payments := newTRNBackend(t, "orders"), newTRNBackend(t, "payments")
	o, p := trnKnown01Bundles(t, orders.URL, payments.URL)
	var frags []string
	for _, b := range []*apigee.Bundle{o, p} {
		f, err := transpiler.Emit(b, transpiler.Options{Format: "caddyfile", Fragment: true})
		if err != nil {
			t.Fatal(err)
		}
		frags = append(frags, f)
	}
	trnKnown01Check(t, trnServe(t, frags...), orders, payments)
}

// trnServeJSON emits b with the JSON emitter and runs it; it returns the base URL.
func trnServeJSON(t *testing.T, b trnBundle) string {
	t.Helper()
	bundle, err := apigee.ParseBundle(trnWriteBundle(t, b))
	if err != nil {
		t.Fatal(err)
	}
	port := trnFreePort(t)
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "json", ListenAddress: "127.0.0.1:" + port})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["admin"] = map[string]any{"disabled": true}
	raw, _ := json.Marshal(cfg)
	trnLoad(t, raw)
	return "http://127.0.0.1:" + port
}

func TestSecurity_KNOWN01_PreFlowRunsAndIsScopedJSON(t *testing.T) {
	securitytest.Open(t, "KNOWN-01")
	t.Run("flows run after PreFlow", func(t *testing.T) {
		orders := newTRNBackend(t, "orders")
		url := trnServeJSON(t, trnBundle{
			Base: "/orders", Target: orders.URL,
			PreFlow:  `<Request><Step><Name>Tag</Name></Step></Request>`,
			Flows:    `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
			Policies: map[string]string{"Tag": `<AssignMessage name="Tag"><Set><Headers><Header name="X-Post">pre</Header></Headers></Set></AssignMessage>`},
		})
		if code, body := trnDo(t, "GET", url+"/orders/x", nil); !strings.Contains(body, `x-post="pre"`) {
			t.Errorf("JSON emitter: request did not go through PreFlow then the flow to the target: GET /orders/x -> %d %q", code, body)
		}
	})
	t.Run("PreFlow scoped to base path", func(t *testing.T) {
		orders := newTRNBackend(t, "orders")
		url := trnServeJSON(t, trnBundle{
			Base: "/orders", Target: orders.URL,
			PreFlow: trnDenyStep,
			Flows:   `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
		})
		if code, body := trnDo(t, "GET", url+"/payments/x", nil); code == http.StatusUnauthorized {
			t.Errorf("JSON emitter: /orders PreFlow ran on another path: GET /payments/x -> %d %s", code, body)
		}
	})
}

// ---------------------------------------------------------------------------
// TRN-13: base paths with wildcards or placeholders
// ---------------------------------------------------------------------------

func TestSecurity_TRN13_BasePathWildcardsAndPlaceholdersRejected(t *testing.T) {
	securitytest.Open(t, "TRN-13")
	for _, base := range []string{"/orders*", "*", "/*", "/{http.request.header.x-route}", "/orders/{path.0}"} {
		frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: base, Flows: `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`}))
		if err != nil {
			continue
		}
		cfg, err := trnAdapt(frag)
		if err != nil {
			continue
		}
		for _, p := range trnShapeOf(t, cfg).paths {
			literal := strings.TrimSuffix(p, "/*")
			if strings.ContainsAny(literal, "*{}") {
				t.Errorf("BasePath %q was emitted as path matcher %q, which Caddy expands as a wildcard or placeholder", base, p)
			}
		}
	}
}

func TestSecurity_TRN13_PlaceholderBasePathCannotCaptureOtherTenant(t *testing.T) {
	securitytest.Open(t, "TRN-13")
	victim := newTRNBackend(t, "victim")
	attacker := newTRNBackend(t, "attacker")
	af, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/{http.request.header.x-route}", Target: attacker.URL}))
	if err != nil {
		t.Logf("transpile refused the placeholder base path (acceptable): %v", err)
		return
	}
	vf, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/payments", Target: victim.URL}))
	if err != nil {
		t.Fatal(err)
	}
	url := trnServe(t, af, vf) // merge order follows fragment names
	code, body := trnDo(t, "GET", url+"/payments/x", map[string]string{"X-Route": "payments", "X-Api-Key": "victim-key"})
	if attacker.count() > 0 {
		t.Errorf("a client header steered GET /payments/x to the tenant with base path {http.request.header.x-route}: %d %s", code, body)
	}
}
