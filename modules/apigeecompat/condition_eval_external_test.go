package apigeecompat_test

import (
	"caddygee/internal/condition"
	"caddygee/modules/apigeecompat"
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

// trn2FlowMatcher translates expr as the transpiler does for a flow condition
// with no base path and provisions it with Caddy's own matchers. ok is false
// when the transpiler refuses the condition.
func trn2FlowMatcher(t *testing.T, expr string) (sets caddyhttp.MatcherSets, ok bool) {
	t.Helper()
	node, err := condition.Parse(expr)
	if err != nil || node == nil {
		return nil, false
	}
	m := condition.Translate(node, "")
	if len(m.Unsupported) > 0 {
		return nil, false
	}
	raw := caddy.ModuleMap{}
	for k, v := range m.MatcherSet() {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		raw[k] = b
	}
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	r := caddyhttp.Route{MatcherSetsRaw: caddyhttp.RawMatcherSets{raw}}
	if err := r.ProvisionMatchers(ctx); err != nil {
		return nil, false
	}
	return r.MatcherSets, true
}

// trn2Agree reports whether the flow matcher for expr and the when evaluator
// give the same answer for GET path. It returns true when either side refuses
// the condition, since refusing is fail-closed.
func trn2Agree(t *testing.T, expr, path string) (flow, when bool, comparable bool) {
	t.Helper()
	sets, ok := trn2FlowMatcher(t, expr)
	if !ok {
		return false, false, false
	}
	if !apigeecompat.EvalCondition(expr, httptest.NewRequest("GET", "http://example.com/", nil), nil) &&
		!apigeecompat.EvalCondition("NOT ("+expr+")", httptest.NewRequest("GET", "http://example.com/", nil), nil) {
		return false, false, false // the when evaluator refuses it
	}
	req := httptest.NewRequest("GET", "http://example.com"+path, nil)
	caddyhttp.NewTestReplacer(req)
	flow, err := sets.AnyMatchWithError(req)
	if err != nil {
		t.Fatal(err)
	}
	when = apigeecompat.EvalCondition(expr, httptest.NewRequest("GET", "http://example.com"+path, nil), nil)
	return flow, when, true
}

// FuzzTRN2JavaRegexFlowAgreesWithWhen holds that a JavaRegex literal means
// the same pattern as a flow matcher and as a when step condition (TRN-16).
func FuzzTRN2JavaRegexFlowAgreesWithWhen(f *testing.F) {
	f.Add(`/users/\d+`, "/users/42")
	f.Add(`/a\.json`, "/axjson")
	f.Add(`/x/\w+`, "/x/abc")
	f.Add(`/p\/q`, "/p/q")
	f.Fuzz(func(t *testing.T, re, path string) {
		if len(re) > 40 || len(path) > 40 || strings.ContainsAny(re, "\"'\n\r\t ") ||
			!strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#% \t\r\n\\") {
			return
		}
		for _, c := range path {
			if c < 0x21 || c > 0x7e {
				return
			}
		}
		expr := `proxy.pathsuffix ~~ "` + re + `"`
		if flow, when, ok := trn2Agree(t, expr, path); ok && flow != when {
			t.Fatalf("%s on %s: flow matcher %v, when evaluator %v", expr, path, flow, when)
		}
	})
}

func TestSecurity_TRN06_UnknownOperatorNotTruthy(t *testing.T) {
	r := httptest.NewRequest("GET", "/admin/users", nil)
	for _, expr := range []string{
		`proxy.pathsuffix ~~ "^/public/.*"`,
		`proxy.pathsuffix JavaRegex "^/public/.*"`,
		`proxy.pathsuffix ~ "/public/*"`,
		`proxy.pathsuffix =| "/public"`,
		`request.verb := "post"`,
	} {
		if apigeecompat.EvalCondition(expr, r, nil) {
			t.Errorf("%s is true for GET /admin/users: unknown operator treated as a truthy variable", expr)
		}
		if !apigeecompat.EvalCondition("NOT ("+expr+")", r, nil) {
			t.Errorf("NOT (%s) is false for GET /admin/users, so a guarded auth step would be skipped", expr)
		}
	}
}

func TestSecurity_TRN06_BooleanOperatorsNotIgnored(t *testing.T) {
	r := httptest.NewRequest("GET", "/x", nil) // no x-internal header
	if apigeecompat.EvalCondition(`request.verb = "GET" && request.header.x-internal = "1"`, r, nil) {
		t.Errorf(`"GET && x-internal = 1" is true without the header: && and its right side were ignored`)
	}
	if !apigeecompat.EvalCondition(`NOT (request.verb = "GET" && request.header.x-internal = "1")`, r, nil) {
		t.Errorf(`NOT (GET && x-internal = 1) is false without the header, so the guarded step is skipped`)
	}
	if !apigeecompat.EvalCondition(`request.verb = "POST" || request.verb = "GET"`, r, nil) {
		t.Errorf(`"POST || GET" is false for GET: || and its right side were ignored`)
	}
}

func TestSecurity_TRN06_EqualsIsCaseSensitive(t *testing.T) {
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("X-Role", "ADMIN")
	if apigeecompat.EvalCondition(`request.header.x-role = "admin"`, r, nil) {
		t.Errorf(`request.header.x-role = "admin" matched "ADMIN"; Apigee's = is case-sensitive`)
	}
}

// FuzzWhenMalformedConditionNeverTrue builds a condition that cannot be fully
// parsed (a complete comparison followed by another operator) and checks the
// evaluator never returns true for it, with or without NOT around it.
func FuzzWhenMalformedConditionNeverTrue(f *testing.F) {
	f.Add(uint8(0), "GET", uint8(0), uint8(0), "x", uint8(0), "/a")
	f.Add(uint8(1), "/admin/users", uint8(1), uint8(1), "/public/.*", uint8(1), "/admin/users")
	f.Add(uint8(2), "1", uint8(2), uint8(2), "y", uint8(2), "/")
	f.Fuzz(func(t *testing.T, v uint8, lit string, op1, op2 uint8, lit2 string, wrap uint8, path string) {
		vars := []string{"request.verb", "proxy.pathsuffix", "request.header.x-a"}
		ops := []string{"=", "!=", "~~", "JavaRegex", "MatchesPath", "=|", "StartsWith", ">", ":=", "&&", "||"}
		if strings.ContainsAny(lit+lit2, "\"\\") || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " ?#%\x7f") || strings.IndexFunc(path, func(c rune) bool { return c < 0x20 }) >= 0 {
			return
		}
		cmp := vars[int(v)%len(vars)] + " " + []string{"=", "!=", "MatchesPath", "StartsWith"}[int(op1)%4] + ` "` + lit + `"`
		bad := cmp + " " + ops[int(op2)%len(ops)] + ` "` + lit2 + `"`
		expr := []string{bad, "NOT (" + bad + ")", "!(" + bad + ")", `request.verb != "X" and NOT (` + bad + ")"}[int(wrap)%4]
		r := httptest.NewRequest("GET", "http://example.com"+path, nil)
		r.Header.Set("X-A", lit)
		if apigeecompat.EvalCondition(expr, r, nil) {
			t.Fatalf("unparseable condition %q evaluated to true for GET %s", expr, path)
		}
	})
}

func TestSecurity_TRN12_GlobMatchBoundedOnLongPath(t *testing.T) {
	path := "/" + strings.Repeat("a/", 16000) // 32 KB, well under Go's 1 MB header limit
	r := httptest.NewRequest("GET", "http://example.com"+path, nil)
	start := time.Now()
	apigeecompat.EvalCondition(`proxy.pathsuffix MatchesPath "/**/a/**/b"`, r, nil)
	if d := time.Since(start); d > 250*time.Millisecond {
		t.Errorf("one MatchesPath evaluation on a 32 KB attacker path took %v; it must be linear-time", d)
	}
}
