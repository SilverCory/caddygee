package main

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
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
