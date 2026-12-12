package condition_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"caddygee/internal/condition"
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

// trnMatcherSets provisions m's JSON matcher set with Caddy's own matchers,
// the same set the emitters produce.
func trnMatcherSets(t *testing.T, m *condition.CaddyMatcher) caddyhttp.MatcherSets {
	t.Helper()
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
		t.Fatalf("provisioning matcher %v: %v", m.MatcherSet(), err)
	}
	return r.MatcherSets
}

func trnCaddyMatch(t *testing.T, sets caddyhttp.MatcherSets, method, path, role string) bool {
	t.Helper()
	req := httptest.NewRequest(method, "http://example.com"+path, nil)
	if role != "" {
		req.Header.Set("X-Role", role)
	}
	caddyhttp.NewTestReplacer(req)
	ok, err := sets.AnyMatchWithError(req)
	if err != nil {
		t.Fatal(err)
	}
	return ok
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
		// The transpiler refuses these; TestSecurity_TRN03_UntranslatableFlowConditionRefused covers it.
		return ""
	}
	sets := trnMatcherSets(t, m)
	for _, method := range trnMethods {
		for _, path := range trnPaths {
			for _, role := range trnRoles {
				if trnCaddyMatch(t, sets, method, path, role) && !ref(method, path, role) {
					return fmt.Sprintf("%s %s (x-role=%q)", method, path, role)
				}
			}
		}
	}
	return ""
}

func TestSecurity_TRN14_AndOfSameVariableNotWidenedToOr(t *testing.T) {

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

// TestSecurity_TRN03_TranslatedMatcherAgreesWithApigee checks that every
// generated condition translates, and that the matcher accepts exactly the
// requests the condition accepts, with and without a base path.
func TestSecurity_TRN03_TranslatedMatcherAgreesWithApigee(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 1500; i++ {
		data := make([]byte, 24)
		rng.Read(data)
		expr, ref := (&trnGen{data: data}).expr(0)
		node, err := condition.Parse(expr)
		if err != nil {
			t.Fatalf("%s: %v", expr, err)
		}
		base := ""
		if i%2 == 1 {
			base = "/orders"
		}
		m := condition.Translate(node, base)
		if len(m.Unsupported) > 0 {
			t.Fatalf("%s: not translated: %v", expr, m.Unsupported)
		}
		sets := trnMatcherSets(t, m)
		prefixes := []string{base}
		if base != "" {
			prefixes = append(prefixes, strings.ToUpper(base))
		}
		for _, method := range trnMethods {
			for _, path := range trnPaths {
				for _, role := range trnRoles {
					want := ref(method, path, role)
					for _, pre := range prefixes {
						if got := trnCaddyMatch(t, sets, method, pre+path, role); got != want {
							t.Fatalf("%s (base %q): %s %s x-role=%q matched=%v, want %v\nmatcher: %#v", expr, base, method, pre+path, role, got, want, m.MatcherSet())
						}
					}
				}
			}
		}
	}
}

func TestSecurity_TRN03_UnsupportedConditionsReported(t *testing.T) {
	for _, expr := range []string{
		`request.content = "x"`,
		`client.ip = "10.0.0.1"`,
		`request.header.x-role`,
		`request.queryparam.debug = null`,
		`proxy.pathsuffix JavaRegex "^/a$|^/b$"`,
		`proxy.pathsuffix JavaRegex "(?<=x)a"`,
		`request.verb > "GET"`,
		`request.header.x{y} = "a"`,
		`environment.name = "prod"`,
		`proxy.pathsuffix MatchesPath "/a" and environment.name = "prod"`,
	} {
		node, err := condition.Parse(expr)
		if err != nil {
			continue
		}
		if m := condition.ToCaddyMatcher(node); len(m.Unsupported) == 0 {
			t.Errorf("%s translated to %v; it must be reported as unsupported", expr, m.MatcherSet())
		}
	}
}

func TestSecurity_TRN03_QueryParamAndRegexMatchers(t *testing.T) {
	cases := []struct {
		expr string
		yes  []string
		no   []string
	}{
		{`request.queryparam.debug = "true"`, []string{"GET /x?debug=true"}, []string{"GET /x", "GET /x?debug=false", "GET /x?debug=true1"}},
		{`proxy.pathsuffix JavaRegex "^/public/.*"`, []string{"GET /public/a/b"}, []string{"GET /admin/public/x", "GET /PUBLIC/x"}},
		{`request.verb = "GET" && proxy.pathsuffix MatchesPath "/public/**"`, []string{"GET /public/a/b"}, []string{"POST /public/a", "GET /private/x"}},
		{`(request.verb = "OPTIONS") || (proxy.pathsuffix = "/health")`, []string{"OPTIONS /x", "GET /health"}, []string{"GET /x", "GET /health/x"}},
		{`request.header.x-role != "admin"`, []string{"GET /x", "GET /x role=user"}, []string{"GET /x role=admin"}},
		{`proxy.pathsuffix MatchesPath "/a/{x}/*"`, []string{"GET /a/{x}/1"}, []string{"GET /a/b/1"}},
		{`request.header.x-role = "a*"`, []string{"GET /x role=a*"}, []string{"GET /x role=ab"}},
	}
	for _, c := range cases {
		node, err := condition.Parse(c.expr)
		if err != nil {
			t.Fatalf("%s: %v", c.expr, err)
		}
		m := condition.ToCaddyMatcher(node)
		if len(m.Unsupported) > 0 {
			t.Fatalf("%s: %v", c.expr, m.Unsupported)
		}
		sets := trnMatcherSets(t, m)
		check := func(req string, want bool) {
			parts := strings.Fields(req)
			role := ""
			if len(parts) == 3 {
				role = strings.TrimPrefix(parts[2], "role=")
			}
			if got := trnCaddyMatch(t, sets, parts[0], parts[1], role); got != want {
				t.Errorf("%s: %s matched=%v, want %v (matcher %v)", c.expr, req, got, want, m.MatcherSet())
			}
		}
		for _, r := range c.yes {
			check(r, true)
		}
		for _, r := range c.no {
			check(r, false)
		}
	}
}

func TestSecurity_TRN04_MatchesPathGlobSemantics(t *testing.T) {
	cases := []struct {
		glob    string
		yes, no []string
	}{
		{"/admin/**", []string{"/admin/x", "/admin/x/y", "/admin/users/42/delete"}, []string{"/admin", "/administrator/x", "/x/admin/y"}},
		{"/items/*", []string{"/items/1", "/items/"}, []string{"/items/1/secret", "/items"}},
		{"/*/admin", []string{"/a/admin"}, []string{"/a/b/admin", "/admin"}},
		{"/**/export", []string{"/a/export", "/a/b/c/export"}, []string{"/a/export/x", "/a/exports"}},
		{"/v1.0/x", []string{"/v1.0/x"}, []string{"/v1a0/x"}},
	}
	for _, c := range cases {
		re := regexp.MustCompile(condition.MatchesPathRegexp(c.glob))
		for _, p := range c.yes {
			if !re.MatchString(p) {
				t.Errorf("MatchesPath %q must match %q", c.glob, p)
			}
		}
		for _, p := range c.no {
			if re.MatchString(p) {
				t.Errorf("MatchesPath %q must not match %q", c.glob, p)
			}
		}
	}
}

func TestSecurity_TRN04_MatchesPathRegexpIsLinear(t *testing.T) {
	re := regexp.MustCompile(condition.MatchesPathRegexp("/**/a/**/a/**/x"))
	time1 := func(n int) time.Duration {
		path := strings.Repeat("/a", n)
		start := time.Now()
		re.MatchString(path)
		return time.Since(start)
	}
	short, long := time1(1<<13), time1(1<<15)
	// Linear time grows 4x here; the old backtracking matcher grew 64x or more.
	if long > 12*short+50*time.Millisecond {
		t.Errorf("4x longer path took %v against %v: not linear", long, short)
	}
}
