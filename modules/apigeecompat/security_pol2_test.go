package apigeecompat

import (
	"bufio"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"caddygee/internal/condition"
	"caddygee/internal/securitytest"
)

// pol2Request builds a request from a raw HTTP/1.1 message, so RequestURI and
// duplicate headers are exactly what a client sent.
func pol2Request(t testing.TB, raw string) *http.Request {
	t.Helper()
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader(raw)))
	if err != nil {
		t.Fatalf("reading request %q: %v", raw, err)
	}
	r.RemoteAddr = "198.51.100.1:1234"
	ctx := context.WithValue(r.Context(), caddyhttp.VarsCtxKey, map[string]any{})
	return r.WithContext(ctx)
}

// pol2Flow runs r through flow_state with basePath and returns the flow state
// the next handler saw, or nil if flow_state didn't call it.
func pol2Flow(t testing.TB, basePath string, r *http.Request) (*FlowState, *http.Request) {
	t.Helper()
	m := FlowStateManager{BasePath: basePath}
	if err := m.Provision(caddy.Context{Context: context.Background()}); err != nil {
		t.Fatal(err)
	}
	var fs *FlowState
	var seen *http.Request
	_ = m.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		fs, _ = GetFlowState(r.Context())
		seen = r
		return nil
	}))
	return fs, seen
}

// ─── POL-21: Caddy's error log and the access log error field ────────────────

func TestSecurity_POL21_AccessLogErrorHasNoCalloutSecrets(t *testing.T) {
	securitytest.Open(t, "POL-21")
	sc := &ServiceCallout{TargetURL: "http://127.0.0.1:1/v1/lookup?key={flowvar.private.backend_key}", TimeoutSeconds: 2}
	if err := sc.Provision(caddy.Context{Context: context.Background()}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	al := &AccessLog{out: &out}
	if err := al.Provision(caddy.Context{}); err != nil {
		t.Fatal(err)
	}
	fs := &FlowState{vars: map[string]interface{}{"private.backend_key": "kvm-secret-value"}}
	r := httptest.NewRequest(http.MethodGet, "/orders/x", nil)
	r = r.WithContext(context.WithValue(context.WithValue(r.Context(), flowStateKey, fs), caddyhttp.VarsCtxKey, map[string]any{}))
	_ = al.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return sc.ServeHTTP(w, r, polNoop)
	}))
	if strings.Contains(out.String(), "kvm-secret-value") {
		t.Errorf("access log error field records the resolved callout URL with a KVM secret: %s", out.String())
	}
}

// ─── POL-22: a cyclic JavaScript value crashes the gateway ───────────────────

const pol22ChildEnv = "CADDYGEE_POL22_CHILD"

func TestSecurity_POL22_CyclicJSValueDoesNotCrashGateway(t *testing.T) {
	securitytest.Open(t, "POL-22")
	if os.Getenv(pol22ChildEnv) == "1" {
		jsc := &JavaScriptCallout{Source: `var o = {}; o.self = o; context.setVariable("x", o); context.getVariable("x");`}
		if err := jsc.Provision(caddy.Context{Context: context.Background()}); err != nil {
			t.Fatal(err)
		}
		fs := &FlowState{vars: map[string]interface{}{}}
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r = r.WithContext(context.WithValue(r.Context(), flowStateKey, fs))
		_ = jsc.ServeHTTP(httptest.NewRecorder(), r, polNoop)
		_ = fs.GetString("x")
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestSecurity_POL22_CyclicJSValueDoesNotCrashGateway$", "-test.count=1")
	cmd.Env = append(os.Environ(), pol22ChildEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := string(out)
		if i := strings.Index(msg, "fatal error"); i >= 0 {
			msg = msg[i:min(len(msg), i+200)]
		}
		t.Errorf("a js_callout storing a cyclic object kills the whole gateway process (%v): %s", err, msg)
	}
}

func pol2PathsFS(base, path string) *FlowState {
	fs := &FlowState{vars: map[string]interface{}{}}
	p := newRequestPaths(base, path)
	fs.paths = &p
	return fs
}

// ─── POL-23: the path guard misses path parameters and double encodings ──────

func TestSecurity_POL23_PathGuardRejectsParametersAndDoubleEncoding(t *testing.T) {
	securitytest.Open(t, "POL-23")
	for _, target := range []string{
		"/orders/..;/admin",
		"/orders/public/..;/admin/users",
		"/orders/%252e%252e/admin",
		"/orders/%252f..%252fadmin",
		"/orders/%c0%ae%c0%ae/admin",
	} {
		r := pol2Request(t, "GET "+target+" HTTP/1.1\r\nHost: gw.example.com\r\n\r\n")
		if ambiguousPath(r) == nil {
			t.Errorf("reject_ambiguous_path passes %q, which a backend that strips path parameters or decodes twice reads as a traversal", target)
		}
	}
	for _, target := range []string{"/orders/items/42", "/orders/a%20b", "/orders/caf%C3%A9"} {
		if err := ambiguousPath(pol2Request(t, "GET "+target+" HTTP/1.1\r\nHost: gw.example.com\r\n\r\n")); err != nil {
			t.Errorf("control: %q rejected: %v", target, err)
		}
	}
}

// ─── POL-24: Unicode case folding reaches a route without its base path ─────

func TestSecurity_POL24_UnicodeFoldedBasePathKeepsSuffix(t *testing.T) {
	securitytest.Open(t, "POL-24")
	for _, target := range []string{
		"/%E2%84%AAiosk/admin/users", // KELVIN SIGN, which Caddy's path matcher lowers to k
		"/k%C4%B0osk/admin/users",    // LATIN CAPITAL LETTER I WITH DOT ABOVE, lowered to i
	} {
		r := pol2Request(t, "GET "+target+" HTTP/1.1\r\nHost: gw.example.com\r\n\r\n")
		if ok, _ := (caddyhttp.MatchPath{"/kiosk", "/kiosk/*"}).MatchWithError(pol2WithReplacer(r)); !ok {
			t.Fatalf("control: Caddy's path matcher no longer routes %q to /kiosk", target)
		}
		if ambiguousPath(r) != nil {
			continue
		}
		fs, _ := pol2Flow(t, "/kiosk", r)
		if fs == nil {
			continue
		}
		if got := fs.GetString("proxy.pathsuffix"); got != "/admin/users" {
			t.Errorf("%s: routed to the /kiosk proxy, but proxy.pathsuffix is %q, so a MatchesPath \"/admin/**\" guard is skipped", target, got)
		}
	}
}

func pol2WithReplacer(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
}

// ─── POL-25: ordered comparisons fall back to string comparison ─────────────

func TestSecurity_POL25_OrderedComparisonDoesNotFallBackToStrings(t *testing.T) {
	securitytest.Open(t, "POL-25")
	for _, v := range []string{"%205000", "5000%20", "0x1388", "5e3%20"} {
		r := pol2Request(t, "GET /orders/x?limit="+v+" HTTP/1.1\r\nHost: gw\r\n\r\n")
		gt := EvalCondition(`request.queryparam.limit > 100`, r, nil)
		le := EvalCondition(`request.queryparam.limit <= 100`, r, nil)
		if !gt && le {
			t.Errorf("limit=%q compares as a string: `> 100` is false and `<= 100` is true, so a `> 100` guard lets it through", r.URL.Query().Get("limit"))
		}
	}
}

// ─── POL-26: built-in variables the gateway never sets read as empty ─────────

func TestSecurity_POL26_UnsetBuiltinVariablesFailClosed(t *testing.T) {
	securitytest.Open(t, "POL-26")
	r := pol2Request(t, "GET /orders/x HTTP/1.1\r\nHost: gw\r\nX-Original-URL: /admin\r\n\r\n")
	for _, cond := range []string{
		`message.header.X-Original-URL != null`,
		`message.verb = "GET"`,
	} {
		if _, err := parseCondition(cond); err == nil && !EvalCondition(cond, r, nil) {
			t.Errorf("%s is accepted but evaluates as if the variable were empty (false for this request)", cond)
		}
	}
}

// ─── POL-27: quota identifiers that name request variables ───────────────────

func TestSecurity_POL27_QuotaIdentifierFromRequestVariables(t *testing.T) {
	securitytest.Open(t, "POL-27")
	for _, ref := range []string{"client.ip", "request.header.x-client-id", "request.queryparam.client"} {
		q := &Quota{Allow: 1, Interval: 60, IdentifierRef: ref, PolicyName: "PerClient"}
		if err := q.Provision(polCtx()); err != nil {
			t.Fatal(err)
		}
		status := func(ip, client string) int {
			r := pol2Request(t, "GET /orders/x?client="+client+" HTTP/1.1\r\nHost: gw\r\nX-Client-Id: "+client+"\r\n\r\n")
			r.RemoteAddr = ip + ":1234"
			caddyhttp.SetVar(r.Context(), caddyhttp.ClientIPVarKey, ip)
			r = r.WithContext(context.WithValue(r.Context(), flowStateKey, &FlowState{vars: map[string]interface{}{}}))
			rec := httptest.NewRecorder()
			_ = q.ServeHTTP(rec, r, polNoop)
			return rec.Code
		}
		status("198.51.100.1", "alice")
		if got := status("198.51.100.2", "bob"); got == http.StatusTooManyRequests {
			t.Errorf("identifier_ref %s: a second client is refused by the first client's quota, so every client shares one counter", ref)
		}
	}
}

// ─── Fuzz targets ────────────────────────────────────────────────────────────

// FuzzPOL2PathGuardAcceptsOnlyCanonicalPaths: a path reject_ambiguous_path
// accepts is already clean, has no dot segments and is what flow_state reports.
func FuzzPOL2PathGuardAcceptsOnlyCanonicalPaths(f *testing.F) {
	for _, s := range []string{"/orders/items/42", "/orders/../admin", "/orders/%2e%2e/x", "/orders//x", "/a/./b", "/a%2fb", "/a/b/", "/caf%C3%A9", "http://h/a/../b", "/x#/../y", "/a\\b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET " + target + " HTTP/1.1\r\nHost: h\r\n\r\n")))
		if err != nil || ambiguousPath(r) != nil {
			return
		}
		p := r.URL.Path
		if got := cleanRequestPath(p); got != strings.TrimSuffix(p, "/") && got != p {
			t.Fatalf("accepted %q but its path %q cleans to %q", target, p, got)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." {
				t.Fatalf("accepted %q with a dot segment in %q", target, p)
			}
		}
		if rp := newRequestPaths("", p); rp.path != cleanRequestPath(p) {
			t.Fatalf("flow_state path %q differs from cleaned %q", rp.path, p)
		}
	})
}

// FuzzPOL2RequestPathsSuffix: proxy.pathsuffix is either the whole path or the
// path with exactly the base path removed, never a partial segment.
func FuzzPOL2RequestPathsSuffix(f *testing.F) {
	for _, s := range [][2]string{{"/orders", "/orders/x"}, {"/orders", "/ORDERS/x"}, {"/orders", "/ordersx"}, {"/kiosk", "/Kiosk/a"}, {"/a/b", "/a/b"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, base, path string) {
		bp, err := normaliseBasePath(base)
		if err != nil || bp == "" {
			return
		}
		rp := newRequestPaths(bp, path)
		if rp.suffix == rp.path {
			return
		}
		prefix := strings.TrimSuffix(rp.path, rp.suffix)
		if !strings.HasSuffix(rp.path, rp.suffix) || !strings.EqualFold(prefix, bp) {
			t.Fatalf("base %q path %q: suffix %q isn't the path with the base path removed", bp, rp.path, rp.suffix)
		}
		if rp.suffix != "" && rp.suffix[0] != '/' {
			t.Fatalf("base %q path %q: suffix %q starts mid-segment", bp, rp.path, rp.suffix)
		}
	})
}

// FuzzPOL2QuotaCounterKeyDistinct: two counters with different projects or
// identifiers never share a key.
func FuzzPOL2QuotaCounterKeyDistinct(f *testing.F) {
	f.Add("project-a", "alice", "project-b", "alice")
	f.Add("project-a", "a\x00b", "project-a\x00a", "b")
	f.Add("p", "a_b", "p", "a/b")
	f.Fuzz(func(t *testing.T, p1, id1, p2, id2 string) {
		if p1 == p2 && id1 == id2 {
			return
		}
		q := &Quota{Allow: 10, Interval: 60, PolicyName: "Q", IdentifierRef: "id"}
		if q.counterKey(p1, id1) == q.counterKey(p2, id2) {
			if strings.Contains(p1+p2, "\x00") {
				// Project IDs can't hold NUL (admin_auth projectIDRE); only
				// those inputs can collide by construction.
				return
			}
			t.Fatalf("(%q, %q) and (%q, %q) share a quota counter", p1, id1, p2, id2)
		}
	})
}

// FuzzPOL2FlowStepPathConditionsAgree: a MatchesPath, StartsWith or = condition
// on proxy.pathsuffix selects the same requests as a Flow condition (Caddy
// path_regexp from the transpiler) and as a Step condition (when). Patterns
// with ** or backslashes (TRN-17, TRN-16) and suffixes with control
// characters, which reject_ambiguous_path refuses, are left out.
func FuzzPOL2FlowStepPathConditionsAgree(f *testing.F) {
	for _, s := range [][3]string{
		{"MatchesPath", "/items/*", "/items/42"},
		{"MatchesPath", "/items/*/x", "/items/a/x"},
		{"MatchesPath", "/*", "/"},
		{"StartsWith", "/items", "/items2"},
		{"=", "/items", "/items"},
		{"MatchesPath", "/a*b", "/axxb"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, op, pattern, suffix string) {
		switch op {
		case "MatchesPath", "StartsWith", "=":
		default:
			return
		}
		if strings.Contains(pattern, "**") || strings.ContainsAny(pattern, "\\\"'") || !strings.HasPrefix(suffix, "/") {
			return
		}
		if strings.IndexFunc(suffix, func(c rune) bool { return c < 0x20 || c == 0x7f }) >= 0 {
			return
		}
		full := "/orders" + suffix
		if cleanRequestPath(full) != full {
			return
		}
		cond := `proxy.pathsuffix ` + op + ` "` + pattern + `"`
		node, err := condition.Parse(cond)
		if err != nil {
			return
		}
		m := condition.Translate(node, "/orders")
		if len(m.Unsupported) > 0 || m.PathRegexp == "" {
			return
		}
		if _, err := parseCondition(cond); err != nil {
			return
		}
		re, err := regexp.Compile(m.PathRegexp)
		if err != nil {
			t.Fatalf("%s: transpiler regexp %q doesn't compile: %v", cond, m.PathRegexp, err)
		}
		flow := re.MatchString(full)
		step := EvalCondition(cond, polReq(http.MethodGet, "/", nil), pol2PathsFS("/orders", full))
		if flow != step {
			t.Fatalf("%s on %s: flow=%v step=%v", cond, full, flow, step)
		}
	})
}

// ─── POL-29: extract_vars path patterns don't see proxy.pathsuffix ──────────

func TestSecurity_POL29_ExtractVarsMatchesPathSuffix(t *testing.T) {
	securitytest.Open(t, "POL-29")
	ev := &ExtractVariables{Prefix: "p", PathPatterns: []string{"/users/{id}"}}
	if err := ev.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	r := pol2Request(t, "GET /orders/users/42 HTTP/1.1\r\nHost: gw\r\n\r\n")
	m := FlowStateManager{BasePath: "/orders"}
	if err := m.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	var got string
	_ = m.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return ev.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			fs, _ := GetFlowState(r.Context())
			got = fs.GetString("p.id")
			return nil
		}))
	}))
	if got != "42" {
		t.Errorf("a PreFlow extract_vars with path_pattern /users/{id} on /orders/users/42 set p.id=%q, not \"42\": it matched the full path, not proxy.pathsuffix", got)
	}
	ev2 := &ExtractVariables{Prefix: "p", PathPatterns: []string{"/{kind}/{id}"}}
	_ = ev2.Provision(polCtx())
	r = pol2Request(t, "GET /orders/users/42 HTTP/1.1\r\nHost: gw\r\n\r\n")
	_ = m.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return ev2.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			fs, _ := GetFlowState(r.Context())
			got = fs.GetString("p.id")
			return nil
		}))
	}))
	if strings.Contains(got, "/") {
		t.Errorf("path_pattern /{kind}/{id} on /orders/users/42 set p.id=%q: the base path shifted the segments and the value spans a slash", got)
	}
}
