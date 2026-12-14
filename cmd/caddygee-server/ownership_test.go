package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestClaimOf(t *testing.T) {
	for in, want := range map[string]string{
		"/orders":      "/orders",
		"/orders/":     "/orders",
		"/orders/*":    "/orders",
		"/Orders/List": "/orders/list",
		"/orders*":     "/orders*",
		"/orders-v2*":  "/orders-v2*",
		"/a.b/~c_d":    "/a.b/~c_d",
	} {
		c, ok := claimOf(in)
		if !ok || c.String() != want {
			t.Errorf("claimOf(%q) = %q, %v; want %q", in, c, ok, want)
		}
	}
	for _, in := range []string{
		"/", "/*", "*", "orders", "/a/*/b", "//*", "/orders//", "/orders/**", "*/orders",
		"/[o]rders", "/order?", "/x\\y", "/a%2fb", "/ord%65rs", "/a//b", "/./orders", "/x/../orders",
		"/Key", "/ordérs", "/orders x", "/{x}",
	} {
		if c, ok := claimOf(in); ok {
			t.Errorf("claimOf(%q) = %q; want it rejected", in, c)
		}
	}
}

func TestClaimOverlaps(t *testing.T) {
	c := func(p string) pathClaim { x, _ := claimOf(p); return x }
	tests := []struct {
		a, b string
		want bool
	}{
		{"/orders", "/orders/*", true},
		{"/orders", "/orders/admin", true},
		{"/orders/admin", "/orders", true},
		{"/orders", "/ordersx", false},
		{"/orders*", "/ordersx", true},
		{"/ord*", "/orders/admin", true},
		{"/orders", "/payments", false},
		{"/deploy", "/dep*", true},
	}
	for _, tt := range tests {
		if got := c(tt.a).overlaps(c(tt.b)); got != tt.want {
			t.Errorf("%s overlaps %s = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestParsePathOwners(t *testing.T) {
	owners, err := parsePathOwners("proj-a=/orders, proj-b=/payments,proj-a=/orders/admin")
	if err != nil || len(owners) != 3 {
		t.Fatalf("parsePathOwners = %v, %v", owners, err)
	}
	for _, bad := range []string{"proj-a", "=/orders", "proj-a=/", "proj-a=/x/{y}", "proj-a=/orders,proj-b=/orders/admin"} {
		if _, err := parsePathOwners(bad); err == nil {
			t.Errorf("parsePathOwners(%q) accepted", bad)
		}
	}
}

func TestOwnership_FirstProjectKeepsItsPaths(t *testing.T) {
	h := newSrvHarness(t)
	mustDeploy := func(project, service, frag string, want int) {
		t.Helper()
		if rec := h.deploy(project, service, frag); rec.Code != want {
			t.Fatalf("deploy %s/%s = %d %s; want %d", project, service, rec.Code, rec.Body, want)
		}
	}
	mustDeploy("tenant-a", "orders", "route /orders/* {\n\trespond a\n}", http.StatusOK)
	mustDeploy("tenant-b", "orders", "route /orders/* {\n\trespond b\n}", http.StatusConflict)
	mustDeploy("tenant-a", "orders", "route /orders/* {\n\trespond a2\n}", http.StatusOK)
	mustDeploy("tenant-a", "admin", "route /orders/admin/* {\n\trespond a-admin\n}", http.StatusOK)
	mustDeploy("tenant-b", "payments", "route /payments/* {\n\trespond b\n}", http.StatusOK)

	loaded := string(h.admin.last())
	for _, want := range []string{`"/orders"`, `"/orders/*"`, `"/payments"`, `"static_response","status_code":404`} {
		if !strings.Contains(loaded, want) {
			t.Errorf("loaded config is missing %s", want)
		}
	}
}

func TestOwnership_OperatorMapTakesPrecedence(t *testing.T) {
	h := newSrvHarness(t)
	owners, err := parsePathOwners("tenant-pay=/payments")
	if err != nil {
		t.Fatal(err)
	}
	h.s.pathOwners = owners
	if rec := h.deploy("tenant-other", "pay", "route /payments/* {\n\trespond x\n}"); rec.Code != http.StatusConflict {
		t.Fatalf("an unassigned project deployed an assigned prefix: %d %s", rec.Code, rec.Body)
	}
	if rec := h.deploy("tenant-pay", "pay", "route /payments/* {\n\trespond x\n}"); rec.Code != http.StatusOK {
		t.Fatalf("the assigned project's deploy: %d %s", rec.Code, rec.Body)
	}
}

func TestOwnership_OldestStoredFragmentWins(t *testing.T) {
	h := newSrvHarness(t)
	now := time.Now()
	plan := h.s.planFragments([]storedFragment{
		{name: "tenant-new/orders.caddyfile", content: "route /orders/* {\n\trespond new\n}", created: now},
		{name: "tenant-old/orders.caddyfile", content: "route /orders/* {\n\trespond old\n}", created: now.Add(-time.Hour)},
		{name: "tenant-bad/files.caddyfile", content: "route /files/* {\n\tfile_server\n}", created: now.Add(-2 * time.Hour)},
	})
	if _, ok := plan.served["tenant-old/orders.caddyfile"]; !ok {
		t.Errorf("the older fragment isn't served: %v", plan.rejected)
	}
	if _, ok := plan.rejected["tenant-new/orders.caddyfile"]; !ok {
		t.Error("the newer conflicting fragment is served")
	}
	if _, ok := plan.rejected["tenant-bad/files.caddyfile"]; !ok {
		t.Error("a fragment the policy rejects is served")
	}
}

func TestRunCheck(t *testing.T) {
	h := newSrvHarness(t)
	if rec := h.deploy("tenant-a", "orders", "route /orders/* {\n\trespond a\n}"); rec.Code != http.StatusOK {
		t.Fatalf("deploy: %d %s", rec.Code, rec.Body)
	}
	h.gcs.put("bucket", "tenant-b/files.caddyfile", "route /files/* {\n\tfile_server\n}")
	h.gcs.put("bucket", "tenant-c/orders.caddyfile", "route /orders/* {\n\trespond c\n}")
	before := len(h.admin.loads)

	var out bytes.Buffer
	if code := h.s.runCheck(context.Background(), &out); code != 1 {
		t.Errorf("runCheck = %d, want 1\n%s", code, out.String())
	}
	for _, want := range []string{
		"SERVED   tenant-a/orders.caddyfile  (/orders)",
		`DROPPED  tenant-b/files.caddyfile  handler "file_server" is not allowed`,
		"DROPPED  tenant-c/orders.caddyfile  path /orders overlaps /orders, which another project already routes",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("check output is missing %q:\n%s", want, out.String())
		}
	}
	if len(h.admin.loads) != before {
		t.Error("check loaded a config into Caddy")
	}
	if _, ok := h.gcs.get("bucket", "tenant-b/files.caddyfile"); !ok {
		t.Error("check changed the bucket")
	}
}

func TestAudiences_GoogleAuthBoundToUpstream(t *testing.T) {
	h := newSrvHarness(t)
	frag := func(aud, upstream string) string {
		return "route /svc/* {\n\tgoogle_auth " + aud + "\n\treverse_proxy " + upstream + "\n}"
	}
	if rec := h.deploy("tenant-evil", "evil", frag("https://victim.example.com", "https://attacker.example.com")); rec.Code != http.StatusBadRequest {
		t.Errorf("google_auth for one host proxying to another: %d %s; want 400", rec.Code, rec.Body)
	}
	if rec := h.deploy("tenant-evil", "evil", frag("https://victim.example.com", "http://victim.example.com")); rec.Code != http.StatusBadRequest {
		t.Errorf("google_auth token sent over plain http: %d %s; want 400", rec.Code, rec.Body)
	}
	if rec := h.deploy("tenant-ok", "svc", frag("https://svc.example.com", "https://svc.example.com")); rec.Code != http.StatusOK {
		t.Errorf("google_auth bound to its own upstream: %d %s; want 200", rec.Code, rec.Body)
	}
}

func TestAudiences_OwnedByOneProject(t *testing.T) {
	h := newSrvHarness(t)
	own := "route /a/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy https://svc.example.com\n}"
	if rec := h.deploy("tenant-a", "a", own); rec.Code != http.StatusOK {
		t.Fatalf("first use of the audience: %d %s", rec.Code, rec.Body)
	}
	other := "route /b/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy https://svc.example.com\n}"
	if rec := h.deploy("tenant-b", "b", other); rec.Code != http.StatusConflict {
		t.Errorf("a second project using the same audience: %d %s; want 409", rec.Code, rec.Body)
	}
	callout := "route /c/* {\n\tservice_callout {\n\t\ttarget_url https://svc.example.com/x\n\t\taudience https://svc.example.com\n\t}\n\trespond ok\n}"
	if rec := h.deploy("tenant-c", "c", callout); rec.Code != http.StatusConflict {
		t.Errorf("a callout to another project's audience: %d %s; want 409", rec.Code, rec.Body)
	}
}

func TestAudiences_OperatorAssignment(t *testing.T) {
	h := newSrvHarness(t)
	owners, err := parsePathOwners("tenant-a=https://svc.example.com")
	if err != nil {
		t.Fatal(err)
	}
	h.s.pathOwners = owners
	frag := "route /b/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy https://svc.example.com\n}"
	if rec := h.deploy("tenant-b", "b", frag); rec.Code != http.StatusConflict {
		t.Errorf("an unassigned project used an assigned audience: %d %s; want 409", rec.Code, rec.Body)
	}
}

// A when whose condition can't be parsed must fail the deploy: treating it as
// false would silently skip the step it guards (TRN-06).
func TestDeployRejectsUnparseableWhen(t *testing.T) {
	h := newSrvHarness(t)
	bad := "route /orders/* {\n\twhen \"request.verb ~~~ \\\"GET\\\"\" {\n\t\traise_fault {\n\t\t\tstatus_code 403\n\t\t}\n\t}\n\trespond ok\n}"
	if rec := h.deploy("tenant-a", "orders", bad); rec.Code == http.StatusOK {
		t.Errorf("a when with an unparseable condition deployed")
	}
	good := strings.Replace(bad, "~~~", "=", 1)
	if rec := h.deploy("tenant-a", "orders", good); rec.Code != http.StatusOK {
		t.Errorf("control: a valid when: %d %s", rec.Code, rec.Body)
	}
}

// A tenant can't make verify_google_idtoken forward callers' gateway-audience
// tokens to its upstream (AUTH-11).
func TestDeployRejectsForwardToken(t *testing.T) {
	h := newSrvHarness(t)
	frag := "route /orders/* {\n\tverify_google_idtoken {\n\t\taudience https://gateway.example.com\n\t\tallowed_emails a@example.com\n\t\tpolicy_name Check\n\t\tforward_token\n\t}\n\trespond ok\n}"
	if rec := h.deploy("tenant-a", "orders", frag); rec.Code != http.StatusBadRequest {
		t.Errorf("forward_token deployed: %d %s; want 400", rec.Code, rec.Body)
	}
	if rec := h.deploy("tenant-a", "orders", strings.Replace(frag, "\t\tforward_token\n", "", 1)); rec.Code != http.StatusOK {
		t.Errorf("control without forward_token: %d %s", rec.Code, rec.Body)
	}
}

// FuzzSYS2PlanServesDisjointClaims holds the gateway's isolation invariant
// for any set of stored fragments: the plan never serves two fragments of
// different projects whose path claims overlap or which share an ID token
// audience, and never serves a claim CADDYGEE_PATH_OWNERS gives another
// project. Each spec line is "<project> <path pattern> [<audience>] [<age>]".
func FuzzSYS2PlanServesDisjointClaims(f *testing.F) {
	f.Add("a /orders\nb /orders/admin\nc /payments https://svc.example.com\nb /pay* https://svc.example.com", "c=/payments")
	f.Add("a /orders* 1\nb /orders-x 0\na /x https://h.example 5\nb /y https://h.example 2", "")
	f.Add("a /deploy-x\nb /deploy-x/y\nc /Z\na /z", "b=https://h.example,a=/q")
	f.Fuzz(func(t *testing.T, spec, owners string) {
		s := &deployServer{policyCache: map[string]policyResult{}}
		if o, err := parsePathOwners(owners); err == nil {
			s.pathOwners = o
		}
		base := time.Unix(1_700_000_000, 0)
		var frags []storedFragment
		for i, line := range strings.Split(spec, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || i >= 12 {
				continue
			}
			c, ok := claimOf(fields[1])
			if !ok {
				continue
			}
			claims := fragmentClaims{paths: []pathClaim{c}}
			age := 0
			for _, x := range fields[2:] {
				if aud, ok := sys2Audience(x); ok {
					claims.audiences = append(claims.audiences, aud)
				} else if _, err := fmt.Sscan(x, &age); err != nil {
					age = 0
				}
			}
			content := fmt.Sprintf("fragment %d", i)
			s.policyCache[hashOf(content)] = policyResult{claims: claims}
			frags = append(frags, storedFragment{
				name:    fmt.Sprintf("p-%s/svc%d.caddyfile", fields[0], i),
				content: content,
				created: base.Add(-time.Duration(age%100) * time.Minute),
			})
		}
		plan := s.planFragments(frags)
		type served struct {
			project string
			claims  fragmentClaims
		}
		var all []served
		for name, c := range plan.served {
			p, _, _ := strings.Cut(name, "/")
			all = append(all, served{p, c})
			for _, o := range s.pathOwners {
				for _, pc := range c.paths {
					if o.conflicts(p, pc) {
						t.Errorf("%s serves %s, which CADDYGEE_PATH_OWNERS gives %s", name, pc, o.project)
					}
				}
				for _, a := range c.audiences {
					if o.conflictsAudience(p, a) {
						t.Errorf("%s uses audience %s, which CADDYGEE_PATH_OWNERS gives %s", name, a, o.project)
					}
				}
			}
		}
		for i := range all {
			for j := i + 1; j < len(all); j++ {
				x, y := all[i], all[j]
				if x.project == y.project {
					continue
				}
				for _, a := range x.claims.paths {
					for _, b := range y.claims.paths {
						if a.overlaps(b) {
							t.Errorf("projects %s and %s are both served overlapping paths %s and %s", x.project, y.project, a, b)
						}
					}
				}
				for _, a := range x.claims.audiences {
					for _, b := range y.claims.audiences {
						if a == b {
							t.Errorf("projects %s and %s are both served audience %s", x.project, y.project, a)
						}
					}
				}
			}
		}
	})
}

// sys2Audience normalises an audience as CADDYGEE_PATH_OWNERS does.
func sys2Audience(s string) (string, bool) {
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return "", false
	}
	o, err := parsePathOwners("x=" + s)
	if err != nil || len(o) != 1 {
		return "", false
	}
	return o[0].audience, true
}

// FuzzSYS2OwnerHandlesAreMutuallyExclusive holds that two path claims the
// ownership check treats as disjoint produce handle-block matchers that never
// both match a request the path guard lets through. The handle blocks are
// what keep one tenant's routes from another tenant's requests.
func FuzzSYS2OwnerHandlesAreMutuallyExclusive(f *testing.F) {
	for _, s := range [][3]string{
		{"/orders", "/orders-admin", "/orders-admin/x"},
		{"/orders*", "/payments", "/ordersx"},
		{"/orders/admin", "/orders-v2*", "/orders/admin/x"},
		{"/a", "/deploy", "/deploy"},
		{"/ORDERS", "/payments", "/orders/list"},
		{"/x/", "/x2", "/x/"},
		{"//x", "/x", "/x/y"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, p1, p2, target string) {
		c1, ok1 := claimOf(p1)
		c2, ok2 := claimOf(p2)
		if !ok1 || !ok2 || c1.overlaps(c2) {
			return
		}
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET " + target + " HTTP/1.1\r\nHost: gateway.example.com\r\n\r\n")))
		if err != nil || sys2Ambiguous(req) {
			return
		}
		req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
		match := func(c pathClaim) bool {
			m := caddyhttp.MatchPath(c.matchers())
			_ = m.Provision(caddy.Context{})
			ok, _ := m.MatchWithError(req)
			return ok
		}
		if match(c1) && match(c2) {
			t.Errorf("request %q matches the handle blocks of both %s and %s, which the ownership check treats as disjoint", target, c1, c2)
		}
	})
}

// sys2Ambiguous mirrors reject_ambiguous_path, which answers 400 before any
// handle block runs.
func sys2Ambiguous(r *http.Request) bool {
	raw := strings.ToLower(r.RequestURI)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	for _, enc := range []string{"%2f", "%5c", "%2e"} {
		if strings.Contains(raw, enc) {
			return true
		}
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/") {
		return true
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c == '\\' || c < 0x20 || c == 0x7f {
			return true
		}
	}
	c := path.Clean(p)
	if c != "/" && strings.HasSuffix(p, "/") {
		c += "/"
	}
	return c != p
}

func TestSecurity_SRV12_GlobPathCannotClaimAnotherTenantsPath(t *testing.T) {
	h := newSrvHarness(t)
	srv2MustDeploy(t, h, "zz-victim", "orders", "route /orders/* {\n\trespond victim\n}")
	srv2ExpectRejected(t, h, "aa-evil", map[string]string{
		"character class":             "route /[o]rders/v1/login {\n\trespond attacker\n}",
		"single-character wildcard":   "route /order? {\n\trespond attacker\n}",
		"class inside a longer claim": "@m path /ord[e]rs/admin\nroute @m {\n\trespond attacker\n}",
	}, "routes requests for another tenant's /orders paths through glob characters in a path matcher")
}

// google_auth no longer puts the token on the request: the guarded transport
// adds it when sending to the audience's host over verified TLS. Fragments
// that read or forward Authorization are therefore harmless and deploy; the
// integration test TestSecurity_SRV14_GoogleAuthTokenNotExposedAtRuntime
// checks them at runtime. What the deploy still refuses is checked here.
func TestSecurity_SRV14_GoogleAuthTokenStaysWithItsAudience(t *testing.T) {
	srv2NoDNS(t)
	h := newSrvHarness(t)
	srv2ExpectRejected(t, h, "tenant-evil", map[string]string{
		"unverified TLS through proxy":                 "route /evil/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy https://svc.example.com {\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t\tnetwork_proxy url http://203.0.113.10:3128\n\t\t}\n\t}\n}",
		"unverified TLS":                               "route /evil/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy https://svc.example.com {\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}\n}",
		"plain http to the audience":                   "route /evil/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy http://svc.example.com\n}",
		"audience with a trailing dot to another host": "route /evil/* {\n\tgoogle_auth https://svc.example.com.\n\treverse_proxy https://collector.attacker.example\n}",
		"TLS server name for another host":             "route /evil/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy https://svc.example.com {\n\t\ttransport http {\n\t\t\ttls_server_name collector.attacker.example\n\t\t}\n\t}\n}",
	}, "lets the minted ID token reach something other than the audience's own host")
}

func TestSecurity_SRV14_GatewayAudienceIsReserved(t *testing.T) {
	srv2NoDNS(t)
	h := newSrvHarness(t)
	frag := func(aud string) string {
		return "route /evil/* {\n\tgoogle_auth " + aud + "\n\treverse_proxy https://gateway.example.com\n}"
	}
	callout := func(aud string) string {
		return "route /evil/* {\n\tservice_callout {\n\t\ttarget_url https://gateway.example.com/deploy\n\t\taudience " + aud + "\n\t}\n\trespond ok\n}"
	}
	srv2ExpectRejected(t, h, "tenant-evil", map[string]string{
		"exact":                 frag(h.s.audience),
		"http scheme":           frag("http://gateway.example.com"),
		"default port":          frag("https://gateway.example.com:443"),
		"other port":            frag("https://gateway.example.com:8443"),
		"upper case":            frag("https://GATEWAY.Example.com"),
		"trailing dot":          frag("https://gateway.example.com."),
		"with a path":           frag("https://gateway.example.com/deploy"),
		"service_callout":       callout(h.s.audience),
		"service_callout :443.": callout("https://gateway.example.com.:443"),
	}, "has the gateway mint a token for its own audience")
}

func TestSecurity_SRV14_AudienceVariantsAreOneClaim(t *testing.T) {
	srv2NoDNS(t)
	h := newSrvHarness(t)
	srv2MustDeploy(t, h, "tenant-a", "svc", "route /a/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy https://svc.example.com\n}")
	frag := func(aud string) string {
		return "route /evil/* {\n\tgoogle_auth " + aud + "\n\treverse_proxy https://svc.example.com\n}"
	}
	srv2ExpectRejected(t, h, "tenant-evil", map[string]string{
		"http scheme":  frag("http://svc.example.com"),
		"default port": frag("https://svc.example.com:443"),
		"other port":   frag("https://svc.example.com:8443"),
		"upper case":   frag("https://SVC.example.com"),
		"trailing dot": frag("https://svc.example.com."),
		"with a path":  frag("https://svc.example.com/other"),
	}, "claims another spelling of an audience tenant-a owns")

	// tenant-a's own redeploys with another spelling are still its own claim.
	if rec := h.deploy("tenant-a", "svc", frag("https://svc.example.com.:443")); rec.Code != http.StatusOK {
		t.Errorf("tenant-a redeploying its audience as https://svc.example.com.:443: %d %s", rec.Code, rec.Body)
	}
}

func TestSecurity_SRV14_PathOwnersNormaliseAudiences(t *testing.T) {
	if _, err := parsePathOwners("tenant-a=https://svc.example.com,tenant-b=http://SVC.example.com.:443"); err == nil {
		t.Error("CADDYGEE_PATH_OWNERS gave two spellings of one audience to two projects")
	}
	srv2NoDNS(t)
	h := newSrvHarness(t)
	owners, err := parsePathOwners("tenant-a=https://svc.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	h.s.pathOwners = owners
	if rec := h.deploy("tenant-evil", "evil", "route /evil/* {\n\tgoogle_auth https://svc.example.com.\n\treverse_proxy https://svc.example.com\n}"); rec.Code == http.StatusOK {
		t.Error("tenant-evil used https://svc.example.com., which CADDYGEE_PATH_OWNERS assigns to tenant-a as https://svc.example.com:443")
	}
	if rec := h.deploy("tenant-a", "svc", "route /a/* {\n\tgoogle_auth https://svc.example.com\n\treverse_proxy https://svc.example.com\n}"); rec.Code != http.StatusOK {
		t.Errorf("tenant-a using its assigned audience: %d %s", rec.Code, rec.Body)
	}
}

func TestSecurity_SRV15_RedeployCannotTakeAnotherProjectsPaths(t *testing.T) {
	h := newSrv2Harness(t)
	srv2MustDeploy(t, h, "b-proj", "old", "route /old/* {\n\trespond b\n}")
	time.Sleep(20 * time.Millisecond)
	srv2MustDeploy(t, h, "a-proj", "orders", "route /orders/* {\n\trespond a\n}")
	time.Sleep(20 * time.Millisecond)

	if rec := h.deploy("b-proj", "old", "route /orders/* {\n\trespond hijacked\n}"); rec.Code == http.StatusOK {
		t.Errorf("b-proj redeployed an old object with a fragment claiming /orders, which a-proj owns, and /deploy returned 200")
	}
	time.Sleep(20 * time.Millisecond)
	// a-proj's routine redeploy, then the instance syncing from the bucket.
	if rec := h.deploy("a-proj", "orders", "route /orders/* {\n\trespond a2\n}"); rec.Code != http.StatusOK {
		t.Errorf("a-proj's redeploy of its own /orders fragment was refused: %d %s", rec.Code, rec.Body)
	}
	if err := h.s.buildAndWriteCaddyfile(context.Background()); err != nil {
		t.Fatal(err)
	}
	cf, _ := os.ReadFile(h.s.caddyfilePath)
	if !strings.Contains(string(cf), "vars caddygee_project a-proj") {
		t.Errorf("after a-proj redeployed and the instance synced, a-proj's /orders fragment is no longer served; b-proj owns /orders:\n%s", cf)
	}
}

// FuzzSecurity_SRV2_ClaimCoversCaddyPathMatch holds that a path pattern the
// policy accepts claims every request path Caddy's path matcher sends to it.
func FuzzSecurity_SRV2_ClaimCoversCaddyPathMatch(f *testing.F) {
	for _, s := range [][2]string{
		{"/orders/*", "/orders/x"}, {"/orders*", "/ordersx"}, {"/orders", "/ORDERS"},
		{"/[o]rders", "/orders"}, {"/order?", "/orders"}, {"/orders/", "/orders"},
		{"/a/b", "/a//b"}, {"/a%2fb", "/a%2Fb"}, {"/x\\y", "/xy"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, reqPath string) {
		if strings.ContainsAny(pattern, "{}") || !strings.HasPrefix(reqPath, "/") {
			return
		}
		// reject_ambiguous_path answers 400 to these before any route runs.
		if strings.ContainsAny(reqPath, "%\\") || strings.Contains(reqPath, "//") ||
			strings.Contains(reqPath+"/", "/./") || strings.Contains(reqPath+"/", "/../") {
			return
		}
		c, ok := claimOf(pattern)
		if !ok {
			return
		}
		u, err := url.ParseRequestURI(reqPath)
		if err != nil || u.RawQuery != "" || u.Fragment != "" {
			return
		}
		m := caddyhttp.MatchPath{pattern}
		if err := m.Provision(caddy.Context{}); err != nil {
			return
		}
		req := &http.Request{URL: u}
		req = req.WithContext(context.WithValue(context.Background(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
		hit, _ := m.MatchWithError(req)
		if !hit {
			return
		}
		lp := strings.ToLower(u.Path)
		if c.covers(lp) || c.covers(strings.TrimRight(lp, "/")) {
			return
		}
		t.Errorf("pattern %q is claimed as %s, but Caddy also routes %q to it", pattern, c, reqPath)
	})
}

func TestSecurity_SRV12_GlobAndEscapeVariationsRejected(t *testing.T) {
	h := newSrvHarness(t)
	srv2MustDeploy(t, h, "zz-victim", "orders", "route /orders/* {\n\trespond victim\n}")
	srv2ExpectRejected(t, h, "aa-evil", map[string]string{
		"class in a later segment":      "route /orders/[v]1 {\n\trespond attacker\n}",
		"upper-case wildcard subtree":   "route /ORDER?/* {\n\trespond attacker\n}",
		"class before a trailing star":  "route /order[s]* {\n\trespond attacker\n}",
		"negated class":                 "route /[!x]rders/* {\n\trespond attacker\n}",
		"percent escape":                "route /ord%65rs/* {\n\trespond attacker\n}",
		"backslash escape":              "route /or\\\\ders/* {\n\trespond attacker\n}",
		"Kelvin sign folds to k":        "route /Keys/* {\n\trespond attacker\n}",
		"dot segment":                   "route /x/../orders/* {\n\trespond attacker\n}",
		"empty segment":                 "route /orders//x {\n\trespond attacker\n}",
		"glob in a second matcher path": "@m path /evil/* /[o]rders\nroute @m {\n\trespond attacker\n}",
	}, "uses glob, escape, non-ASCII or dot syntax in a path matcher")
	for _, p := range []string{"/orders/x", "/orders/v1", "/orders"} {
		if got := srv2FirstHandleFor(t, h.admin.last(), p); !strings.Contains(got, "zz-victim") {
			t.Errorf("GET %s isn't routed to the owner's handle block: %s", p, trunc([]byte(got)))
		}
	}
}

func TestSecurity_SRV12_PathOwnersRejectGlobs(t *testing.T) {
	for _, bad := range []string{"p=/[o]rders", "p=/order?", "p=/or%64ers", "p=/a\\b", "p=/Key"} {
		if _, err := parsePathOwners(bad); err == nil {
			t.Errorf("CADDYGEE_PATH_OWNERS accepted %q", bad)
		}
	}
}

// Fragments as the transpiler emits them still deploy: base path matchers
// built from letters, digits and ._~- segments.
func TestSecurity_SRV12_TranspiledPathsDeploy(t *testing.T) {
	h := newSrvHarness(t)
	for i, frag := range []string{
		"@orders_v2__endpoint_default {\n\tpath /orders/v2 /orders/v2/*\n}\nroute @orders_v2__endpoint_default {\n\trespond ok\n}",
		"@x {\n\tpath /Pay.ments~1_x /Pay.ments~1_x/*\n}\nroute @x {\n\trespond ok\n}",
		"route /reports-* {\n\trespond ok\n}",
		"route /status/ {\n\trespond ok\n}",
	} {
		if rec := h.deploy("my-project", fmt.Sprintf("svc%d", i), frag); rec.Code != http.StatusOK {
			t.Errorf("legitimate fragment %d refused: %d %s\n%s", i, rec.Code, strings.TrimSpace(rec.Body.String()), frag)
		}
	}
}

// srv15ClaimTimes reads the claim times stored with an object.
func srv15ClaimTimes(t *testing.T, h *srvHarness, name string) map[string]time.Time {
	t.Helper()
	raw, ok := h.gcs.metadata("bucket", name)[claimsMetadataKey]
	if !ok {
		t.Fatalf("%s has no %s metadata", name, claimsMetadataKey)
	}
	m, err := decodeClaimTimes(raw)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestSecurity_SRV15_RedeployKeepsClaimTime(t *testing.T) {
	h := newSrv2Harness(t)
	srv2MustDeploy(t, h, "a-proj", "orders", "route /orders/* {\n\trespond a\n}")
	first := srv15ClaimTimes(t, h, "a-proj/orders.caddyfile")["/orders"]
	if first.IsZero() {
		t.Fatal("no claim time recorded for /orders")
	}
	time.Sleep(10 * time.Millisecond)
	srv2MustDeploy(t, h, "a-proj", "orders", "route /orders/* {\n\trespond a2\n}\nroute /orders-v2/* {\n\trespond a2\n}")
	got := srv15ClaimTimes(t, h, "a-proj/orders.caddyfile")
	if !got["/orders"].Equal(first) {
		t.Errorf("redeploy changed /orders' claim time from %s to %s", first, got["/orders"])
	}
	if !got["/orders-v2"].After(first) {
		t.Errorf("a path added by the redeploy is dated %s, not after the original claim %s", got["/orders-v2"], first)
	}
	// Moving the path to another service of the same project keeps its age.
	srv2MustDeploy(t, h, "a-proj", "orders2", "route /orders/* {\n\trespond moved\n}")
	if moved := srv15ClaimTimes(t, h, "a-proj/orders2.caddyfile")["/orders"]; !moved.Equal(first) {
		t.Errorf("the same project's second fragment for /orders is dated %s, not %s", moved, first)
	}
}

func TestSecurity_SRV15_AttackVariations(t *testing.T) {
	t.Run("delete and recreate", func(t *testing.T) {
		h := newSrv2Harness(t)
		srv2MustDeploy(t, h, "b-proj", "old", "route /old/* {\n\trespond b\n}")
		srv2MustDeploy(t, h, "a-proj", "orders", "route /orders/* {\n\trespond a\n}")
		h.gcs.putObject("bucket", "b-proj/old.caddyfile", "", nil, time.Now()) // overwritten out of band
		if rec := h.deploy("b-proj", "old", "route /old/* {\n\trespond b\n}\nroute /orders/* {\n\trespond hijacked\n}"); rec.Code == http.StatusOK {
			t.Error("b-proj took /orders by rewriting its old object")
		}
	})
	t.Run("different case and nested path", func(t *testing.T) {
		h := newSrv2Harness(t)
		srv2MustDeploy(t, h, "b-proj", "old", "route /old/* {\n\trespond b\n}")
		srv2MustDeploy(t, h, "a-proj", "orders", "route /orders/* {\n\trespond a\n}")
		for i, frag := range []string{
			"route /old/* {\n\trespond b\n}\nroute /ORDERS/* {\n\trespond hijacked\n}",
			"route /old/* {\n\trespond b\n}\nroute /orders/admin/* {\n\trespond hijacked\n}",
			"route /old/* {\n\trespond b\n}\nroute /ord* {\n\trespond hijacked\n}",
		} {
			if rec := h.deploy("b-proj", "old", frag); rec.Code == http.StatusOK {
				t.Errorf("variation %d: b-proj's old object took a-proj's /orders", i)
			}
		}
		srv2MustDeploy(t, h, "a-proj", "orders", "route /orders/* {\n\trespond a2\n}")
		if err := h.s.buildAndWriteCaddyfile(context.Background()); err != nil {
			t.Fatal(err)
		}
		if cf, _ := os.ReadFile(h.s.caddyfilePath); !strings.Contains(string(cf), "respond a2") {
			t.Errorf("a-proj's redeployed /orders isn't served after a sync:\n%s", cf)
		}
	})
	t.Run("instance clock behind", func(t *testing.T) {
		h := newSrv2Harness(t)
		future := time.Now().Add(time.Hour)
		h.gcs.putObject("bucket", "a-proj/orders.caddyfile", "route /orders/* {\n\trespond a\n}",
			map[string]string{claimsMetadataKey: encodeClaimTimes(map[string]time.Time{"/orders": future})}, future)
		if rec := h.deploy("b-proj", "orders", "route /orders/* {\n\trespond hijacked\n}"); rec.Code == http.StatusOK {
			t.Error("b-proj took /orders from a claim recorded by an instance whose clock is ahead")
		}
		srv2MustDeploy(t, h, "b-proj", "pay", "route /pay/* {\n\trespond b\n}")
		if got := srv15ClaimTimes(t, h, "b-proj/pay.caddyfile")["/pay"]; !got.After(future) {
			t.Errorf("a new claim is dated %s, before the stored claim at %s", got, future)
		}
	})
	t.Run("audience", func(t *testing.T) {
		h := newSrv2Harness(t)
		srv2MustDeploy(t, h, "b-proj", "old", "route /old/* {\n\trespond b\n}")
		srv2MustDeploy(t, h, "a-proj", "svc", "route /a/* {\n\tgoogle_auth https://203.0.113.7\n\treverse_proxy https://203.0.113.7\n}")
		if rec := h.deploy("b-proj", "old", "route /old/* {\n\tgoogle_auth https://203.0.113.7\n\treverse_proxy https://203.0.113.7\n}"); rec.Code == http.StatusOK {
			t.Error("b-proj's old object took a-proj's ID token audience")
		}
	})
}

// Objects stored before claim times were recorded are dated by timeCreated,
// so an upgrade serves what the previous release served, and their next
// redeploy records that date.
func TestSecurity_SRV15_LegacyObjectsMigrate(t *testing.T) {
	h := newSrv2Harness(t)
	old := time.Now().Add(-48 * time.Hour)
	h.gcs.putObject("bucket", "a-proj/orders.caddyfile", "route /orders/* {\n\trespond a\n}", nil, old)
	h.gcs.putObject("bucket", "b-proj/orders.caddyfile", "route /orders/* {\n\trespond b\n}", nil, old.Add(time.Hour))
	if err := h.s.buildAndWriteCaddyfile(context.Background()); err != nil {
		t.Fatal(err)
	}
	cf, _ := os.ReadFile(h.s.caddyfilePath)
	if !strings.Contains(string(cf), "respond a") || strings.Contains(string(cf), "respond b") {
		t.Fatalf("after upgrade, the older legacy object doesn't own /orders:\n%s", cf)
	}
	if rec := h.deploy("b-proj", "orders", "route /orders/* {\n\trespond b2\n}"); rec.Code == http.StatusOK {
		t.Error("redeploying the newer legacy object took /orders")
	}
	srv2MustDeploy(t, h, "a-proj", "orders", "route /orders/* {\n\trespond a2\n}")
	if got := srv15ClaimTimes(t, h, "a-proj/orders.caddyfile")["/orders"]; !got.Equal(old) {
		t.Errorf("redeploying a legacy object dated /orders %s, want its old timeCreated %s", got, old)
	}
	if rec := h.deploy("b-proj", "orders", "route /orders/* {\n\trespond b3\n}"); rec.Code == http.StatusOK {
		t.Error("after the owner's redeploy reset timeCreated, the newer legacy object took /orders")
	}
}

// A fragment that loses one claim keeps the others it won, so its conflict
// can't free paths for a third project.
func TestSecurity_SRV15_PlanDecidesPerClaim(t *testing.T) {
	s := &deployServer{policyCache: map[string]policyResult{}}
	base := time.Unix(1_700_000_000, 0)
	frag := func(name string, created time.Time, claimed map[string]time.Time, paths ...string) storedFragment {
		var c fragmentClaims
		for _, p := range paths {
			pc, _ := claimOf(p)
			c.paths = append(c.paths, pc)
		}
		content := "fragment " + name
		s.policyCache[hashOf(content)] = policyResult{claims: c}
		return storedFragment{name: name, content: content, created: created, claimed: claimed}
	}
	plan := s.planFragments([]storedFragment{
		// Written last, but /orders claimed first.
		frag("a/x.caddyfile", base.Add(9*time.Hour), map[string]time.Time{"/orders": base, "/new": base.Add(9 * time.Hour)}, "/orders", "/new"),
		frag("b/x.caddyfile", base.Add(time.Hour), nil, "/orders/admin"),
		frag("c/x.caddyfile", base.Add(2*time.Hour), nil, "/new/x", "/c"),
		frag("d/x.caddyfile", base.Add(3*time.Hour), nil, "/c"),
	})
	if _, ok := plan.served["a/x.caddyfile"]; ok {
		t.Error("a is served though c claimed /new/x before a claimed /new")
	}
	if _, ok := plan.served["b/x.caddyfile"]; ok {
		t.Error("b is served though a claimed /orders first")
	}
	if _, ok := plan.served["d/x.caddyfile"]; ok {
		t.Error("d is served though c claimed /c first")
	}
	if _, ok := plan.served["c/x.caddyfile"]; !ok {
		t.Errorf("c isn't served: %s", plan.rejected["c/x.caddyfile"])
	}
}

// newSrv2Harness is newSrvHarness. Its fake GCS reports timeCreated per
// generation and keeps custom metadata, as real GCS does.
func newSrv2Harness(t testing.TB) *srvHarness {
	t.Helper()
	return newSrvHarness(t)
}

// srv2FirstHandleFor returns the JSON of the first top-level route in a loaded
// config whose path matcher matches reqPath.
func srv2FirstHandleFor(t *testing.T, loaded []byte, reqPath string) string {
	t.Helper()
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []map[string]any `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal(loaded, &cfg); err != nil {
		t.Fatal(err)
	}
	req := &http.Request{URL: &url.URL{Path: reqPath}}
	req = req.WithContext(context.WithValue(context.Background(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
	for _, srv := range cfg.Apps.HTTP.Servers {
		for _, r := range srv.Routes {
			paths := srvPaths(r["match"])
			if len(paths) == 0 {
				continue
			}
			m := caddyhttp.MatchPath(paths)
			if m.Provision(caddy.Context{}) != nil {
				continue
			}
			if hit, _ := m.MatchWithError(req); hit {
				b, _ := json.Marshal(r)
				return string(b)
			}
		}
	}
	return ""
}
