package apigeecompat

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
