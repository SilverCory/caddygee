package apigeecompat_test

import (
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"caddygee/modules/apigeecompat"
)

// TestConditionLiteralsMeanTheSameInFlowsAndSteps checks each escape form
// against both evaluators: the flow matcher the transpiler emits and the
// when handler that runs step conditions.
func TestConditionLiteralsMeanTheSameInFlowsAndSteps(t *testing.T) {
	cases := []struct {
		expr, path, header string
		want               bool
	}{
		{`proxy.pathsuffix ~~ "/users/\d+"`, "/users/42", "", true},
		{`proxy.pathsuffix ~~ "/users/\d+"`, "/users/ddd", "", false},
		{`proxy.pathsuffix ~~ "/a\.json"`, "/a.json", "", true},
		{`proxy.pathsuffix ~~ "/a\.json"`, "/axjson", "", false},
		{`proxy.pathsuffix ~~ "/p\/q"`, "/p/q", "", true},
		{`proxy.pathsuffix ~~ "/x\s*y"`, "/xy", "", true},
		{`proxy.pathsuffix ~~ "/x\s*y"`, "/xsy", "", false},
		{`proxy.pathsuffix ~~ "/w/\w+"`, "/w/abc_1", "", true},
		{`proxy.pathsuffix ~~ "/w/\w+"`, "/w/a-b", "", false},
		{`proxy.pathsuffix ~~ '/q/\d+'`, "/q/7", "", true},
		{`request.header.x = "a\\b"`, "/", `a\\b`, true},
		{`request.header.x = "a\\b"`, "/", `a\b`, false},
		{`request.header.x = "say \"hi\""`, "/", `say "hi"`, true},
		{`request.header.x = 'it\'s'`, "/", `it's`, true},
		{`request.header.x = 'a\"b'`, "/", `a\"b`, true},
		{`request.header.x = "a  b"`, "/", "a  b", true},
		{`request.header.x = "a  b"`, "/", "a b", false},
		{`request.header.x ~~ "\d{3}"`, "/", "123", true},
		{`request.header.x ~~ "\d{3}"`, "/", "ddd", false},
	}
	for _, c := range cases {
		sets, ok := trn2FlowMatcher(t, c.expr)
		if !ok {
			t.Errorf("%s: the transpiler refused a condition it should translate", c.expr)
			continue
		}
		req := httptest.NewRequest("GET", "http://example.com"+c.path, nil)
		if c.header != "" {
			req.Header.Set("X", c.header)
		}
		caddyhttp.NewTestReplacer(req)
		flow, err := sets.AnyMatchWithError(req)
		if err != nil {
			t.Fatal(err)
		}
		req2 := httptest.NewRequest("GET", "http://example.com"+c.path, nil)
		if c.header != "" {
			req2.Header.Set("X", c.header)
		}
		when := apigeecompat.EvalCondition(c.expr, req2, nil)
		if flow != c.want || when != c.want {
			t.Errorf("%s on %s (X: %q): flow matcher %v, when %v, want %v", c.expr, c.path, c.header, flow, when, c.want)
		}
	}
}

// TestConditionUnterminatedLiteralRefusedByBoth checks a backslash before the
// closing quote escapes it in both parsers, so neither reads a shorter literal.
func TestConditionUnterminatedLiteralRefusedByBoth(t *testing.T) {
	for _, expr := range []string{`request.header.x = "a\\"`, `request.header.x = "a\"`, `request.header.x = 'a\'`} {
		if _, ok := trn2FlowMatcher(t, expr); ok {
			t.Errorf("%s: the transpiler accepted an unterminated literal", expr)
		}
		r := httptest.NewRequest("GET", "http://example.com/", nil)
		if apigeecompat.EvalCondition(expr, r, nil) || apigeecompat.EvalCondition("NOT ("+expr+")", r, nil) {
			t.Errorf("%s: the when evaluator accepted an unterminated literal", expr)
		}
	}
}
