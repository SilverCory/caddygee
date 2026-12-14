package main

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"caddygee/internal/condition"
)

func TestMatcherPolicyRejectsMoreExpressionForms(t *testing.T) {
	h := newSrvHarness(t)
	m := func(body string) string {
		return "@m {\n\tpath /evil/*\n\t" + body + "\n}\nroute @m {\n\trespond hit\n}"
	}
	srv2ExpectRejected(t, h, "tenant-evil", map[string]string{
		"system placeholder shorthand": m("expression `{system.hostname} == 'x'`"),
		"ph() system":                  m("expression `ph(req, 'system.wd') != ''`"),
		"ph() vars":                    m("expression `ph(req, 'http.vars.caddygee_project') == 'tenant-a'`"),
		"ph() name from a header":      m("expression `ph(req, ph(req, 'http.request.header.X-Name')) == 'x'`"),
		"ph() name from format":        m("expression `ph(req, '%s'.format(['env.HOME'])) == 'x'`"),
		"cel.bind":                     m("expression `cel.bind(k, 'env.HOME', ph(req, k) != '')`"),
		"comprehension":                m("expression `['env.HOME'].exists(k, ph(req, k) != '')`"),
		"header value placeholder":     m("expression `header({'X-Guess': '\\x7benv.HOME}'})`"),
		"file() CEL matcher":           m("expression `file({'try_files': ['/etc/passwd']})`"),
		"vars() CEL matcher":           m("expression `vars({'caddygee_project': 'tenant-a'})`"),
		"remote_ip() CEL matcher":      m("expression `remote_ip('10.0.0.0/8')`"),
		"expression in not":            m("not expression `ph(req, 'env.HOME') == ''`"),
		"vars matcher":                 m("vars {http.vars.caddygee_project} tenant-a"),
		"vars_regexp matcher":          m("vars_regexp {http.vars.caddygee_project} ^tenant"),
		"file matcher in not":          m("not file /etc/passwd"),
		"header matcher placeholder":   m("header X-Guess {system.hostname}"),
		"query matcher placeholder":    m("query q={system.hostname}"),
		"nested vars matcher":          "route /evil/* {\n\t@in vars {http.vars.caddygee_project} tenant-a\n\trespond @in hit\n}",
	}, "lets a matcher read the gateway's environment, files or internal variables")
}

// The transpiler emits CEL for OR, NOT and query parameters; all of it must
// still be accepted.
func TestMatcherPolicyAcceptsTranspiledConditions(t *testing.T) {
	conds := []string{
		`request.verb = "GET" or request.header.X-Mode = "a"`,
		`request.queryparam.q = "x" and request.verb = "POST"`,
		`request.queryparam.page MatchesPath "/a/**" or request.queryparam.q =| "pre"`,
		`not (request.header.Authorization = null) and (request.verb = "GET" or request.verb = "HEAD" or request.queryparam.debug = "1")`,
		`(proxy.pathsuffix MatchesPath "/orders/*" and request.verb = "GET") or request.header.X-Admin ~~ "ye[s]+"`,
		`request.header.X-A = "{env.HOME}" or request.queryparam.x = "}"`,
		`request.verb != "GET" and request.queryparam.n ~ "ab*"`,
	}
	for _, c := range conds {
		node, err := condition.Parse(c)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		m := condition.Translate(node, "/orders")
		if len(m.Unsupported) > 0 {
			t.Fatalf("%s: %v", c, m.Unsupported)
		}
		b, _ := json.Marshal(m.MatcherSet())
		var set any
		json.Unmarshal(b, &set)
		if err := checkMatcherSet(0, set); err != nil {
			t.Errorf("transpiled condition %q refused: %v\nmatcher: %s", c, err, b)
		}
	}
}

func TestMatcherPolicyAcceptsHandWrittenMatchers(t *testing.T) {
	h := newSrvHarness(t)
	frag := "@m {\n\tpath /ok/*\n\tmethod GET POST\n\theader X-Mode a\n\theader_regexp X-Id ^[0-9]{2,4}$\n\tpath_regexp ^/ok/[a-z]+$\n\tquery debug=1\n\tnot header X-Skip *\n\texpression `{http.request.uri.query.q}.startsWith('a') || method('PUT')`\n}\nroute @m {\n\trespond ok\n}"
	if rec := h.deploy("tenant-ok", "matchers", frag); rec.Code != http.StatusOK {
		t.Errorf("legitimate matchers refused: %d %s", rec.Code, strings.TrimSpace(rec.Body.String()))
	}
}

// FuzzExpressionPolicyReadsOnlyRequestPlaceholders holds that an expression
// the policy accepts reads, as Caddy compiles it, only allowed request
// placeholders, each named when it is compiled.
func FuzzExpressionPolicyReadsOnlyRequestPlaceholders(f *testing.F) {
	for _, s := range []string{
		"{http.request.uri.query.q}.startsWith('a') || method('GET')",
		"ph(req, 'env.HOME') == ''",
		"ph(req, 'en' + 'v.HOME') == ''",
		"{http.request.method} == 'GET' && !header_regexp('X-A', '^b$')",
		"header({'X-A': '*'}) && path_regexp('^/a$')",
		"\\{env.HOME} == 'x'",
		"{http.request.header.X-A} == {http.request.uri.query.b}",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, expr string) {
		if checkExpression(expr) != nil {
			return
		}
		ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		defer cancel()
		m := &caddyhttp.MatchExpression{Expr: expr}
		if err := m.Provision(ctx); err != nil {
			return
		}
		for _, p := range m.Placeholders() {
			if !allowedRequestPlaceholder(p) {
				t.Errorf("accepted expression %q reads placeholder %q", expr, p)
			}
		}
	})
}

func TestSecurity_SRV13_ExpressionCannotReadEnvOrFiles(t *testing.T) {
	h := newSrvHarness(t)
	srv2ExpectRejected(t, h, "tenant-evil", map[string]string{
		"ph() env oracle":           "@m {\n\tpath /evil/*\n\texpression \"ph(req, 'env.DEBUG_SIGNING_KEY').startsWith(ph(req, 'http.request.header.X-Guess'))\"\n}\nroute @m {\n\trespond hit\n}",
		"ph() env, concatenated":    "@m {\n\tpath /evil/*\n\texpression \"ph(req, 'en' + 'v.DEBUG_SIGNING_KEY') == 'x'\"\n}\nroute @m {\n\trespond hit\n}",
		"ph() file oracle":          "@m {\n\tpath /evil/*\n\texpression \"ph(req, 'file./etc/caddy/Caddyfile').contains(ph(req, 'http.request.header.X-Guess'))\"\n}\nroute @m {\n\trespond hit\n}",
		"file matcher probes disk":  "@m {\n\tpath /evil/*\n\tfile /etc/passwd\n}\nroute @m {\n\trespond exists\n}",
		"nested expression matcher": "route /evil/* {\n\t@in expression \"ph(req, 'env.HOME') != ''\"\n\trespond @in hit\n}",
	}, "lets a matcher read environment variables or files on the gateway")
}
