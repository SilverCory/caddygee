package apigeecompat

import (
	"caddygee/internal/condition"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func condReq(method, path string) *http.Request {
	r := httptest.NewRequest(method, "/", nil)
	r.URL.Path = path
	return r
}

func TestSecurity_TRN06_OperatorTable(t *testing.T) {
	fs := polFS()
	fs.Set("role", "Admin")
	fs.Set("n", "10")
	r := condReq("GET", "/orders/items/42")
	r.Header.Set("X-Mode", "a b")
	r.URL.RawQuery = "q=1"
	cases := []struct {
		cond string
		want bool
	}{
		{`request.verb = "GET"`, true},
		{`request.verb == "GET"`, true},
		{`request.verb Equals "GET"`, true},
		{`request.verb Is "GET"`, true},
		{`request.verb = "get"`, false},
		{`request.verb != "get"`, true},
		{`request.verb NotEquals "GET"`, false},
		{`request.verb IsNot "POST"`, true},
		{`role := "admin"`, true},
		{`role EqualsCaseInsensitive "ADMIN"`, true},
		{`n > 9`, true},
		{`n >= 10`, true},
		{`n < 10`, false},
		{`n <= 10`, true},
		{`n GreaterThan 2`, true},
		{`n LesserThan 2`, false},
		{`proxy.pathsuffix =| "/orders/"`, true},
		{`proxy.pathsuffix StartsWith "/items"`, false},
		{`proxy.pathsuffix ~~ "/orders/items/[0-9]+"`, true},
		{`proxy.pathsuffix JavaRegex "/orders/items"`, false},
		{`proxy.pathsuffix ~ "/orders/*"`, true},
		{`proxy.pathsuffix Matches "/orders/items/4?"`, true},
		{`proxy.pathsuffix Like "/orders"`, false},
		{`proxy.pathsuffix ~/ "/orders/*/42"`, true},
		{`proxy.pathsuffix MatchesPath "/orders/*"`, false},
		{`proxy.pathsuffix LikePath "/orders/**"`, true},
		{`request.header.x-mode = "a b"`, true},
		{`request.header.x-mode = 'a b'`, true},
		{`request.queryparam.q = "1"`, true},
		{`request.uri = "/orders/items/42?q=1"`, true},
		{`request.verb = "GET" && (role = "x" || n = "10")`, true},
		{`request.verb = "GET" and not (role = "Admin")`, false},
		{`!(request.verb = "POST")`, true},
		{`request.header.x-missing = null`, true},
		{`request.header.x-mode != null`, true},
	}
	for _, c := range cases {
		if got := evalCondition(c.cond, r, fs); got != c.want {
			t.Errorf("%s = %v, want %v", c.cond, got, c.want)
		}
	}
}

// Every one of these must be false, and stay false under NOT, because the
// evaluator can't fully understand it.
func TestSecurity_TRN06_UnparseableIsFalseEvenUnderNot(t *testing.T) {
	r := condReq("GET", "/admin")
	for _, c := range []string{
		`request.verb Like2 "GET"`,
		`request.verb !~ "GET"`,
		`(request.verb = "GET"`,
		`request.verb = "GET")`,
		`request.verb = "GET" request.verb = "GET"`,
		`request.verb =`,
		`request.verb = "unterminated`,
		`"GET" = request.verb`,
		`request.verb & "x"`,
		`request.verb = "GET" | x`,
		`proxy.pathsuffix ~~ "(?=lookahead)"`,
		`proxy.pathsuffix MatchesPath null`,
		`request.formparam.admin = "true"`,
		`request.content = "x"`,
		`proxy.pathsuffix MatchesPath "/files/**.json"`,
		`AND`,
		strings.Repeat("(", 100) + `request.verb = "GET"` + strings.Repeat(")", 100),
	} {
		if evalCondition(c, r, nil) {
			t.Errorf("%s evaluated true", c)
		}
		if evalCondition("NOT ("+c+")", r, nil) {
			t.Errorf("NOT (%s) evaluated true", c)
		}
	}
}

func TestSecurity_TRN06_ProvisionedWhenNeverMatchesOnParseError(t *testing.T) {
	c := &Conditional{Condition: `NOT (proxy.pathsuffix ~~~ "/public/.*")`}
	c.node, c.parseErr = parseCondition(c.Condition)
	if c.parseErr == nil {
		t.Fatal("~~~ parsed")
	}
	inner := &condInnerRec{}
	c.inner = inner
	_ = c.ServeHTTP(httptest.NewRecorder(), condReq("GET", "/admin"), polNoop)
	if inner.ran {
		t.Error("inner handler ran for a condition that doesn't parse")
	}
}

func TestSecurity_TRN06_CaddyfileSingleQuotedCondition(t *testing.T) {
	h, err := polParse(t, "when \"request.header.x = \\\"a b\\\" && request.verb = \\\"GET\\\"\" {\n raise_fault {\n status_code 403\n }\n}", parseConditionalCaddyfile)
	if err != nil {
		t.Fatal(err)
	}
	c := h.(*Conditional)
	r := condReq("GET", "/")
	r.Header.Set("X", "a b")
	if !evalCondition(c.Condition, r, nil) {
		t.Errorf("condition %q from one quoted argument doesn't match", c.Condition)
	}
}

func TestSecurity_TRN12_MatchesPathSemantics(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"/admin/**", "/admin", true},
		{"/admin/**", "/admin/", true},
		{"/admin/**", "/admin/a/b/c", true},
		{"/admin/**", "/administrator", false},
		{"/items/*", "/items/1", true},
		{"/items/*", "/items/1/2", false},
		{"/**/a", "/a", true},
		{"/**/a", "/x/y/a", true},
		{"/**/a", "/xa", false},
		{"**", "/anything/at/all", true},
		{"/a.b", "/axb", false},
	}
	for _, c := range cases {
		r := condReq("GET", c.path)
		if got := evalCondition(`proxy.pathsuffix MatchesPath "`+c.pattern+`"`, r, nil); got != c.want {
			t.Errorf("%s MatchesPath %s = %v, want %v", c.path, c.pattern, got, c.want)
		}
	}
}

func TestSecurity_POL01_FlowStatePathVariables(t *testing.T) {
	m := FlowStateManager{}
	m.BasePath = "/orders/v1/"
	if err := (&m).Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	cases := []struct{ path, suffix, full string }{
		{"/orders/v1/admin/users", "/admin/users", "/orders/v1/admin/users"},
		{"/orders/v1//admin/users", "/admin/users", "/orders/v1/admin/users"},
		{"/orders/v1/x/../admin/", "/admin/", "/orders/v1/admin/"},
		{"/ORDERS/v1/admin", "/admin", "/ORDERS/v1/admin"},
		{"/orders/v1", "", "/orders/v1"},
	}
	for _, c := range cases {
		var fs *FlowState
		r := condReq("GET", c.path)
		_ = m.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			fs, _ = GetFlowState(r.Context())
			return nil
		}))
		// A later strip_prefix or a policy writing the variable must not change it.
		r.URL.Path = "/admin/users"
		fs.Set("proxy.pathsuffix", "/public")
		if got := resolveVar("proxy.pathsuffix", r, fs); got != c.suffix {
			t.Errorf("%s: proxy.pathsuffix = %q, want %q", c.path, got, c.suffix)
		}
		if got := resolveVar("request.path", r, fs); got != c.full {
			t.Errorf("%s: request.path = %q, want %q", c.path, got, c.full)
		}
		if got := resolveVar("proxy.basepath", r, fs); got != "/orders/v1" {
			t.Errorf("%s: proxy.basepath = %q", c.path, got)
		}
	}
}

func TestSecurity_POL01_FlowStateCaddyfile(t *testing.T) {
	h, err := polParse(t, "flow_state {\n base_path \"/orders/v1\"\n}", parseFlowStateCaddyfile)
	if err != nil {
		t.Fatal(err)
	}
	if got := h.(FlowStateManager).BasePath; got != "/orders/v1" {
		t.Errorf("base_path = %q", got)
	}
	if _, err := polParse(t, "flow_state {\n bogus x\n}", parseFlowStateCaddyfile); err == nil {
		t.Error("unknown flow_state subdirective accepted")
	}
	for _, bad := range []string{"orders", "/orders/*", "/{http.request.host}", "/a b", `/a"b`} {
		m := &FlowStateManager{BasePath: bad}
		if err := m.Provision(polCtx()); err == nil {
			t.Errorf("base_path %q provisioned", bad)
		}
	}
}

func TestSecurity_POL05_FlowValueString(t *testing.T) {
	fs := polFS()
	fs.Set("b", true)
	fs.Set("f", 2.5)
	fs.Set("i", int64(7))
	fs.Set("big", float64(1e21))
	fs.Set("arr", []interface{}{"a", "b"})
	for k, want := range map[string]string{"b": "true", "f": "2.5", "i": "7", "big": "1000000000000000000000", "arr": `["a","b"]`, "missing": ""} {
		if got := fs.GetString(k); got != want {
			t.Errorf("GetString(%s) = %q, want %q", k, got, want)
		}
	}
	r := polReq("GET", "/", fs)
	if !evalCondition(`b`, r, fs) || !evalCondition(`i = 7`, r, fs) {
		t.Error("non-string flow variables not visible to conditions")
	}
}

type condInnerRec struct{ ran bool }

func (h *condInnerRec) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	h.ran = true
	return nil
}

func TestSecurity_POL01_ConditionPathIsNormalised(t *testing.T) {
	for _, p := range []string{"//admin/users", "/./admin/users", "/x/../admin/users"} {
		r := polReq("GET", "/", polFS())
		r.URL.Path = p
		if !evalCondition(`proxy.pathsuffix MatchesPath "/admin/**"`, r, polFS()) {
			t.Errorf("path %q is not matched by MatchesPath \"/admin/**\"; a guard on /admin/** is skipped for a path the backend treats as /admin/users", p)
		}
	}
}

func TestSecurity_POL05_NonStringFlowVarsCompareAsStrings(t *testing.T) {
	fs := polFS()
	fs.Set("jwt.VJ.decoded.claim.email_verified", false)
	fs.Set("jwt.VJ.decoded.claim.tier", float64(3))
	r := polReq("GET", "/", fs)
	for _, c := range []string{
		`jwt.VJ.decoded.claim.email_verified = false`,
		`jwt.VJ.decoded.claim.email_verified = "false"`,
		`jwt.VJ.decoded.claim.tier = 3`,
		`jwt.VJ.decoded.claim.tier > 2`,
	} {
		if !evalCondition(c, r, fs) {
			t.Errorf("condition %q is false: non-string JWT claims read as empty, so the guarded step is skipped", c)
		}
	}

	j := &JavaScriptCallout{Source: `context.setVariable("blocked", true); context.setVariable("n", 5);`}
	if err := j.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	fs2 := polFS()
	r2 := polReq("GET", "/", fs2)
	if err := j.ServeHTTP(httptest.NewRecorder(), r2, polNoop); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{`blocked = true`, `blocked`, `n > 3`} {
		if !evalCondition(c, r2, fs2) {
			t.Errorf("condition %q is false after JavaScript set a boolean/number; a RaiseFault guarded by it fails open", c)
		}
	}

	q := &Quota{LimitRef: "lim", Interval: 60}
	if err := q.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	var codes []int
	for i := 0; i < 2; i++ {
		fs3 := polFS()
		fs3.Set("lim", int64(1))
		w := httptest.NewRecorder()
		_ = q.ServeHTTP(w, polReq("GET", "/", fs3), polNoop)
		codes = append(codes, w.Code)
	}
	if codes[1] != http.StatusTooManyRequests {
		t.Errorf("quota limit_ref set to the number 1 was ignored; second request got %d, want 429", codes[1])
	}
}

func TestSecurity_POL06_ConditionsEvaluateLikeApigee(t *testing.T) {
	fs := polFS()
	fs.Set("role", "ADMIN")
	r := polReq("GET", "/orders?debug=true", fs)
	r.URL.Path = "/admin/users"
	cases := []struct {
		cond string
		want bool
	}{
		{`request.verb = "POST" || request.verb = "GET"`, true},
		{`request.verb = "GET" && request.header.x = "1"`, false},
		{`proxy.pathsuffix ~~ "/public.*"`, false},
		{`proxy.pathsuffix JavaRegex "/public.*"`, false},
		{`proxy.pathsuffix =| "/admin"`, true},
		{`request.verb == "GET" xyz garbage`, false},
		{`role = "admin"`, false},
		{`role := "admin"`, true},
		{`request.queryparam.debug = "true"`, true},
	}
	for _, c := range cases {
		if got := evalCondition(c.cond, r, fs); got != c.want {
			t.Errorf("condition %q evaluated to %v, Apigee gives %v", c.cond, got, c.want)
		}
	}
}

func TestSecurity_POL06_WhenKeepsQuotedValues(t *testing.T) {
	h, err := polParse(t, "when request.header.x-role = \"a b\" {\n raise_fault {\n status_code 403\n }\n}", parseConditionalCaddyfile)
	if err != nil {
		t.Fatal(err)
	}
	c := h.(*Conditional)
	r := polReq("GET", "/", polFS())
	r.Header.Set("X-Role", "a")
	if evalCondition(c.Condition, r, polFS()) {
		t.Errorf("condition parsed as %q matches header value \"a\"; the quoted literal \"a b\" was split", c.Condition)
	}
}

// FuzzPOLWhenPartialParseNeverTrue: appending a token that is never valid
// Apigee syntax must not leave the condition true.
func FuzzPOLWhenPartialParseNeverTrue(f *testing.F) {
	for _, s := range []string{`request.verb = "GET"`, `request.verb = "GET" && x = "1"`, `request.header.a != null`, `NOT (x = "1")`, `request.verb`, `(request.verb = "GET")`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, expr string) {
		r := polReq("GET", "/", polFS())
		r.Header.Set("A", "1")
		full := expr + " @@unparseable@@"
		if evalCondition(full, r, polFS()) {
			t.Fatalf("condition %q contains unparseable input but evaluated true", full)
		}
	})
}

func TestSecurity_POL20_MatchesPathIsLinear(t *testing.T) {
	path := strings.Repeat("/a", 8000)
	r := polReq("GET", "/", polFS())
	r.URL.Path = path
	start := time.Now()
	evalCondition(`proxy.pathsuffix MatchesPath "/**/a/**/x"`, r, polFS())
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Errorf("MatchesPath with two ** took %v on a 16 KB client path; cost grows polynomially with path length", d)
	}
}

// FuzzPOL2FlowStepPathConditionsAgree: a MatchesPath, StartsWith or = condition
// on proxy.pathsuffix selects the same requests as a Flow condition (Caddy
// path_regexp from the transpiler) and as a Step condition (when). Patterns
// with ** or backslashes (TRN-16) and suffixes with control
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
