package apigeecompat_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"caddygee/internal/condition"
	"caddygee/internal/securitytest"
	"caddygee/modules/apigeecompat"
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

func trn2Segments(data []byte, parts []string) string {
	var b strings.Builder
	for _, c := range data {
		b.WriteByte('/')
		b.WriteString(parts[int(c)%len(parts)])
	}
	if b.Len() == 0 {
		return "/"
	}
	return b.String()
}

// FuzzTRN2MatchesPathFlowAgreesWithWhen holds that a MatchesPath condition
// selects the same paths as a flow matcher and as a when step condition, so
// a flow's auth steps cover every path the condition names (TRN-17).
func FuzzTRN2MatchesPathFlowAgreesWithWhen(f *testing.F) {
	f.Add([]byte{0, 3}, []byte{0})       // /admin/** vs /admin
	f.Add([]byte{1, 3, 2}, []byte{1, 2}) // /a/**/b vs /a/b
	f.Add([]byte{3, 4}, []byte{4})       // /**/export vs /export
	f.Add([]byte{1, 5}, []byte{1, 2})    // /a/* vs /a/b
	f.Fuzz(func(t *testing.T, glob, path []byte) {
		securitytest.Open(t, "TRN-17")
		if len(glob) > 6 || len(path) > 6 {
			return
		}
		g := trn2Segments(glob, []string{"admin", "a", "b", "**", "export", "*"})
		p := trn2Segments(path, []string{"admin", "a", "b", "", "export", "x"})
		if strings.Contains(p, "//") || (len(path) > 0 && strings.HasSuffix(p, "/") && p != "/") {
			p = strings.ReplaceAll(p, "//", "/")
		}
		expr := `proxy.pathsuffix MatchesPath "` + g + `"`
		if flow, when, ok := trn2Agree(t, expr, p); ok && flow != when {
			t.Fatalf("%s on %s: flow matcher %v, when evaluator %v", expr, p, flow, when)
		}
	})
}

// FuzzTRN2JavaRegexFlowAgreesWithWhen holds that a JavaRegex literal means
// the same pattern as a flow matcher and as a when step condition (TRN-16).
func FuzzTRN2JavaRegexFlowAgreesWithWhen(f *testing.F) {
	f.Add(`/users/\d+`, "/users/42")
	f.Add(`/a\.json`, "/axjson")
	f.Add(`/x/\w+`, "/x/abc")
	f.Add(`/p\/q`, "/p/q")
	f.Fuzz(func(t *testing.T, re, path string) {
		securitytest.Open(t, "TRN-16")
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
