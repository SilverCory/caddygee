package transpiler_test

import (
	"net/http"
	"strings"
	"testing"
)

// TestSecurity_TRN03_FlowConditionsMatchLikeApigee serves a flow guarded by
// Deny under each condition, in both output formats, and checks that exactly
// the requests the condition accepts reach Deny.
func TestSecurity_TRN03_FlowConditionsMatchLikeApigee(t *testing.T) {
	type req struct {
		method, path, role string
	}
	reqs := []req{
		{"GET", "/orders/a", ""}, {"POST", "/orders/a", ""}, {"DELETE", "/orders/a/b", "admin"},
		{"GET", "/orders/admin/x", ""}, {"GET", "/orders/admin/x/y", "user"}, {"GET", "/orders/ADMIN/x", ""},
		{"GET", "/ORDERS/admin/x", ""}, {"GET", "/orders/items/1", ""}, {"GET", "/orders/items/1/secret", ""},
		{"GET", "/orders/public/x?debug=true", ""}, {"OPTIONS", "/orders/health", ""}, {"GET", "/orders/health", "admin"},
		{"GET", "/orders//admin/x", ""}, {"GET", "/orders/x/../admin/x", ""},
	}
	pathOf := func(r req) string {
		p, _, _ := strings.Cut(r.path, "?")
		p = strings.Replace(p, "//", "/", -1)
		p = strings.Replace(p, "/x/../", "/", -1)
		return strings.TrimPrefix(strings.TrimPrefix(p, "/orders"), "/ORDERS")
	}
	cases := []struct {
		cond string
		ref  func(r req) bool
	}{
		{`proxy.pathsuffix MatchesPath "/admin/**"`, func(r req) bool { return strings.HasPrefix(pathOf(r), "/admin/") }},
		{`proxy.pathsuffix MatchesPath "/items/*"`, func(r req) bool {
			s := pathOf(r)
			return strings.HasPrefix(s, "/items/") && !strings.Contains(s[len("/items/"):], "/")
		}},
		{`(request.verb = "POST") or (request.verb = "DELETE")`, func(r req) bool { return r.method == "POST" || r.method == "DELETE" }},
		{`NOT (request.verb = "GET")`, func(r req) bool { return r.method != "GET" }},
		{`request.verb = "GET" &amp;&amp; proxy.pathsuffix JavaRegex "/admin/.*"`, func(r req) bool {
			return r.method == "GET" && strings.HasPrefix(pathOf(r), "/admin/")
		}},
		{`request.verb = "OPTIONS" || request.header.x-role = "admin"`, func(r req) bool { return r.method == "OPTIONS" || r.role == "admin" }},
		{`request.queryparam.debug = "true"`, func(r req) bool { return strings.HasSuffix(r.path, "?debug=true") }},
		{`request.path MatchesPath "/orders/a/**"`, func(r req) bool { return strings.HasPrefix(r.path, "/orders/a/") }},
		{`NOT (proxy.pathsuffix MatchesPath "/admin/**") and NOT (request.verb ~~ "^(POST|DELETE)$")`, func(r req) bool {
			return !strings.HasPrefix(pathOf(r), "/admin/") && r.method != "POST" && r.method != "DELETE"
		}},
		{`proxy.pathsuffix MatchesPath "/admin/**" and proxy.pathsuffix MatchesPath "/**/y"`, func(r req) bool {
			s := pathOf(r)
			return strings.HasPrefix(s, "/admin/") && strings.HasSuffix(s, "/y")
		}},
	}
	for _, c := range cases {
		b := trnBundle{
			Base:     "/orders",
			Flows:    `<Flow name="f"><Condition>` + c.cond + `</Condition>` + trnDenyStep + `</Flow>`,
			PostFlow: `<Request><Step><Name>Tag</Name></Step></Request>`,
			Policies: map[string]string{"Tag": `<AssignMessage name="Tag"><Set><Headers><Header name="X-Post">1</Header></Headers></Set></AssignMessage>`},
		}
		for _, format := range []string{"caddyfile", "json"} {
			t.Run(format+" "+c.cond, func(t *testing.T) {
				be := newTRNBackend(t, "orders")
				b.Target = be.URL
				var url string
				if format == "json" {
					url = trnServeJSON(t, b)
				} else {
					frag, err := trnFragment(t, trnWriteBundle(t, b))
					if err != nil {
						t.Fatalf("transpile: %v", err)
					}
					url = trnServe(t, frag)
				}
				for _, r := range reqs {
					hdr := map[string]string{}
					if r.role != "" {
						hdr["X-Role"] = r.role
					}
					code, body := trnDo(t, r.method, url+r.path, hdr)
					if got, want := code == http.StatusUnauthorized, c.ref(r); got != want {
						t.Errorf("%s %s (x-role=%q): flow matched=%v, want %v (%d %s)", r.method, r.path, r.role, got, want, code, body)
					}
				}
			})
		}
	}
}
