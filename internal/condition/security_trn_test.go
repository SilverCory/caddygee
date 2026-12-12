package condition_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"caddygee/internal/condition"
	"caddygee/internal/securitytest"
)

// ---------------------------------------------------------------------------
// TRN-11: malformed conditions panic the parser
// ---------------------------------------------------------------------------

func trnParseNoPanic(expr string) (err error, panicked any) {
	defer func() { panicked = recover() }()
	_, err = condition.Parse(expr)
	return err, nil
}

func TestSecurity_TRN11_MalformedConditionReturnsError(t *testing.T) {
	securitytest.Open(t, "TRN-11")
	for _, expr := range []string{
		`request.verb = "GET`,
		`request.verb = "GET\`,
		`request.header.x = "a"b"`,
		`"`,
		`'`,
		`(request.verb = "GET"`,
	} {
		err, p := trnParseNoPanic(expr)
		if p != nil {
			t.Errorf("condition.Parse(%q) panicked: %v", expr, p)
			continue
		}
		if err == nil {
			t.Errorf("condition.Parse(%q) accepted a malformed condition", expr)
		}
	}
}

func FuzzConditionParseNeverPanics(f *testing.F) {
	securitytest.Open(f, "TRN-11")
	for _, s := range []string{`request.verb = "GET"`, `a = "b`, `x = 'y\`, `NOT (a = "b") and c`, `((`, `"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, expr string) {
		if _, p := trnParseNoPanic(expr); p != nil {
			t.Fatalf("condition.Parse(%q) panicked: %v", expr, p)
		}
	})
}

// ---------------------------------------------------------------------------
// TRN-03 / TRN-04 / TRN-14: a translated matcher must never match a request
// that the Apigee condition rejects.
// ---------------------------------------------------------------------------

// trnRef is a reference evaluator for the generated subset of Apigee
// conditions, with Apigee semantics.
type trnRef func(method, path, role string) bool

var trnPatterns = []string{"/a", "/admin", "/a/*", "/a/**", "/admin/**", "/*/admin", "/**/x", "/a/*/c", "/admin/*"}
var trnPrefixes = []string{"/a", "/admin", "/b/"}
var trnMethods = []string{"GET", "POST", "DELETE"}
var trnPaths = []string{"/", "/a", "/a/", "/a/b", "/a/b/c", "/a/admin/x", "/admin", "/admin/x", "/admin/x/y", "/b/admin", "/b/x", "/q/r/x"}
var trnRoles = []string{"", "admin", "user"}

// trnGlob implements Apigee MatchesPath: * is one path segment, ** any number.
func trnGlob(pattern string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch {
		case strings.HasPrefix(pattern[i:], "**"):
			b.WriteString(".*")
			i++
		case pattern[i] == '*':
			b.WriteString("[^/]*")
		default:
			b.WriteString(regexp.QuoteMeta(pattern[i : i+1]))
		}
	}
	b.WriteString("$")
	return regexp.MustCompile(b.String())
}

type trnGen struct {
	data []byte
	pos  int
}

func (g *trnGen) next() int {
	if g.pos >= len(g.data) {
		return 0
	}
	b := g.data[g.pos]
	g.pos++
	return int(b)
}

func (g *trnGen) expr(depth int) (string, trnRef) {
	k := g.next() % 7
	if depth >= 3 {
		k %= 4
	}
	switch k {
	case 0:
		m := trnMethods[g.next()%len(trnMethods)]
		return `request.verb = "` + m + `"`, func(method, _, _ string) bool { return method == m }
	case 1:
		p := trnPatterns[g.next()%len(trnPatterns)]
		re := trnGlob(p)
		if g.next()%2 == 0 {
			return `proxy.pathsuffix MatchesPath "` + p + `"`, func(_, path, _ string) bool { return re.MatchString(path) }
		}
		lit := strings.ReplaceAll(p, "*", "x")
		return `proxy.pathsuffix = "` + lit + `"`, func(_, path, _ string) bool { return path == lit }
	case 2:
		pre := trnPrefixes[g.next()%len(trnPrefixes)]
		return `proxy.pathsuffix StartsWith "` + pre + `"`, func(_, path, _ string) bool { return strings.HasPrefix(path, pre) }
	case 3:
		if g.next()%2 == 0 {
			return `request.header.x-role != null`, func(_, _, role string) bool { return role != "" }
		}
		r := trnRoles[1+g.next()%2]
		return `request.header.x-role = "` + r + `"`, func(_, _, role string) bool { return role == r }
	case 4:
		s, f := g.expr(depth + 1)
		return "NOT (" + s + ")", func(m, p, r string) bool { return !f(m, p, r) }
	case 5:
		a, fa := g.expr(depth + 1)
		b, fb := g.expr(depth + 1)
		return "(" + a + ") and (" + b + ")", func(m, p, r string) bool { return fa(m, p, r) && fb(m, p, r) }
	default:
		a, fa := g.expr(depth + 1)
		b, fb := g.expr(depth + 1)
		return "(" + a + ") or (" + b + ")", func(m, p, r string) bool { return fa(m, p, r) || fb(m, p, r) }
	}
}

// trnCaddyMatch evaluates a CaddyMatcher the way the emitted Caddyfile named
// matcher does: each field is ANDed, values within a field are ORed, and each
// excluded path is its own `not path` line. It uses Caddy's own matchers.
func trnCaddyMatch(t *testing.T, m *condition.CaddyMatcher, method, path, role string) bool {
	t.Helper()
	req := httptest.NewRequest(method, "http://example.com"+path, nil)
	if role != "" {
		req.Header.Set("X-Role", role)
	}
	repl := caddy.NewReplacer()
	req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, repl))

	matchPath := func(ps []string) bool {
		mp := caddyhttp.MatchPath(append([]string(nil), ps...))
		if err := mp.Provision(caddy.Context{}); err != nil {
			t.Fatal(err)
		}
		ok, err := mp.MatchWithError(req)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if len(m.Methods) > 0 {
		ok, _ := caddyhttp.MatchMethod(m.Methods).MatchWithError(req)
		if m.NegateMethods {
			ok = !ok
		}
		if !ok {
			return false
		}
	}
	if len(m.Paths) > 0 && !matchPath(m.Paths) {
		return false
	}
	for _, p := range m.ExcludePaths {
		if matchPath([]string{p}) {
			return false
		}
	}
	for k, v := range m.Headers {
		ok, _ := caddyhttp.MatchHeader(http.Header{k: {v}}).MatchWithError(req)
		if !ok {
			return false
		}
	}
	for _, h := range m.HeadersPresent {
		ok, _ := caddyhttp.MatchHeader(http.Header{h: {"*"}}).MatchWithError(req)
		if !ok {
			return false
		}
	}
	if len(m.HeaderRegexp) > 0 || len(m.NegateHeaderRegexp) > 0 {
		t.Fatalf("generator produced a header regexp matcher it does not model")
	}
	return true
}

// trnCheckNotMorePermissive returns a description of the first request the
// translated matcher accepts but the condition rejects, or "".
func trnCheckNotMorePermissive(t *testing.T, expr string, ref trnRef) string {
	node, err := condition.Parse(expr)
	if err != nil {
		return "" // refused
	}
	m := condition.ToCaddyMatcher(node)
	if len(m.Unsupported) > 0 {
		// Accepted only because TRN-03's fix turns this into a transpile error;
		// TestSecurity_TRN03_UntranslatableFlowConditionRefused covers it.
		return ""
	}
	for _, method := range trnMethods {
		for _, path := range trnPaths {
			for _, role := range trnRoles {
				if trnCaddyMatch(t, m, method, path, role) && !ref(method, path, role) {
					return fmt.Sprintf("%s %s (x-role=%q)", method, path, role)
				}
			}
		}
	}
	return ""
}

func TestSecurity_TRN14_AndOfSameVariableNotWidenedToOr(t *testing.T) {
	securitytest.Open(t, "TRN-14")
	cases := []struct {
		expr string
		ref  trnRef
	}{
		{`proxy.pathsuffix MatchesPath "/admin/**" and proxy.pathsuffix MatchesPath "/**/x"`,
			func(_, p, _ string) bool {
				return trnGlob("/admin/**").MatchString(p) && trnGlob("/**/x").MatchString(p)
			}},
		{`request.verb = "GET" and request.verb = "POST"`,
			func(string, string, string) bool { return false }},
		{`proxy.pathsuffix StartsWith "/a" and (proxy.pathsuffix = "/a/b" or proxy.pathsuffix = "/b/x")`,
			func(_, p, _ string) bool { return p == "/a/b" }},
	}
	for _, c := range cases {
		if bad := trnCheckNotMorePermissive(t, c.expr, c.ref); bad != "" {
			t.Errorf("%s: emitted matcher accepts %s, which the condition rejects (AND became OR)", c.expr, bad)
		}
	}
}

// FuzzConditionMatcherNotMorePermissive generates conditions over verb, path
// and one header, translates them, and checks with Caddy's own matchers that
// the matcher never accepts a request the condition rejects.
func FuzzConditionMatcherNotMorePermissive(f *testing.F) {
	securitytest.Open(f, "TRN-03")
	securitytest.Open(f, "TRN-04")
	securitytest.Open(f, "TRN-14")
	for _, seed := range [][]byte{
		{1, 3, 0}, // MatchesPath "/a/**"
		{1, 1, 0}, // MatchesPath "/a/*"
		{5, 1, 4, 0, 1, 7, 0},
		{4, 1, 4, 0},    // NOT MatchesPath "/admin/**"
		{6, 0, 0, 0, 1}, // GET or POST
		{0, 1},
		{3, 0},
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		g := &trnGen{data: data}
		expr, ref := g.expr(0)
		if bad := trnCheckNotMorePermissive(t, expr, ref); bad != "" {
			t.Fatalf("condition %q: translated matcher accepts %s, which the condition rejects", expr, bad)
		}
	})
}
