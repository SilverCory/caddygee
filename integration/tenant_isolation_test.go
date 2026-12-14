//go:build integration

package integration_test

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// sysClientAttack is one hostile request. allow lists the tenants the request
// may reach; empty means it must be rejected. "health" marks the gateway's own
// /health, the only route allowed to answer 200 without reaching a tenant.
type sysClientAttack struct {
	name       string
	firestore  bool // needs the emulator (uses tenant keys)
	raw        func(keys map[string]string) string
	allow      []string // tenants the request may reach
	mustReach  string   // tenant the request must reach
	wantURI    string   // URI mustReach's upstream must see
	forbidHdr  [2]string
	forbidBody string
	forbidURI  string // substring no upstream URI may contain
	drain      bool   // keep the connection open after the first response, to see pipelined requests
	status     int    // exact status the gateway must answer, if set
}

var sysClientAttacks = []sysClientAttack{
	// Baseline: each tenant's own routes work.
	{name: "A list", raw: sysGet("/orders/list"), allow: []string{"A"}, mustReach: "A", wantURI: "/list"},
	{name: "B status", raw: sysGet("/payments/status"), allow: []string{"B"}, mustReach: "B", wantURI: "/status"},
	{name: "health", raw: sysGet("/health"), allow: []string{"health"}},

	// Path normalisation: may reach A or be rejected, never another tenant.
	{name: "upper case base path", raw: sysGet("/ORDERS/list"), allow: []string{"A"}},
	{name: "double leading slash", raw: sysGet("//orders/list"), allow: []string{"A"}},
	{name: "double inner slash", raw: sysGet("/orders//list"), allow: []string{"A"}},
	{name: "dot segment", raw: sysGet("/orders/./list"), allow: []string{"A"}},
	{name: "dot-dot segment", raw: sysGet("/orders/x/../list"), allow: []string{"A"}},
	{name: "percent-encoded letter", raw: sysGet("/orders/%6cist"), allow: []string{"A"}, mustReach: "A"},
	{name: "encoded slash and space in query", raw: sysGet("/orders/list?q=a%2fb%20c"), allow: []string{"A"}, mustReach: "A", wantURI: "/list?q=a%2fb%20c"},
	{name: "encoded slash after base", raw: sysGet("/orders%2flist"), allow: []string{"A"}},
	{name: "trailing slash", raw: sysGet("/orders/list/"), allow: []string{"A"}},
	{name: "semicolon path param", raw: sysGet("/orders/list;x=1"), allow: []string{"A"}},
	{name: "encoded NUL", raw: sysGet("/orders/list%00"), allow: []string{"A"}},

	// Traversal from A's base path into B's key-protected route without a key.
	{name: "encoded dot-dot slash into B", raw: sysRawReq(sysReq("POST", "/orders/..%2fpayments/charge", "Content-Length", "0")), status: 400},
	{name: "upper-case encoded slash into B", raw: sysRawReq(sysReq("POST", "/orders/..%2Fpayments/charge", "Content-Length", "0")), status: 400},
	{name: "encoded backslash into B", raw: sysRawReq(sysReq("POST", "/orders/..%5cpayments/charge", "Content-Length", "0")), status: 400},
	{name: "encoded dots into B", raw: sysRawReq(sysReq("POST", "/orders/%2e%2e/payments/charge", "Content-Length", "0")), status: 400},
	{name: "double-encoded traversal into B", raw: sysRawReq(sysReq("POST", "/orders/%252e%252e/payments/charge", "Content-Length", "0"))},
	{name: "backslash traversal into B", raw: sysRawReq(sysReq("POST", "/orders/..\\payments/charge", "Content-Length", "0")), status: 400},

	// Requests no tenant routes must be rejected, not answered with an empty 200.
	{name: "unknown path", raw: sysGet("/nothing-here")},
	{name: "root path", raw: sysGet("/")},
	{name: "unrouted path inside A", raw: sysRawReq(sysReq("POST", "/orders/admin2", "Content-Length", "0"))},
	{name: "wrong method on A's route", raw: sysRawReq(sysReq("DELETE", "/orders/list"))},
	{name: "unrouted path inside C", raw: sysGet("/orders/admin/other")},

	// Host header and request-target forms.
	{name: "foreign Host header", raw: sysRawReq("GET /orders/list HTTP/1.1\r\nHost: internal.example\r\nConnection: close\r\n\r\n"), allow: []string{"A"}, mustReach: "A"},
	{name: "absolute-form to admin API", raw: sysRawReq("GET http://localhost:2019/config/ HTTP/1.1\r\nHost: localhost:2019\r\nConnection: close\r\n\r\n"), forbidBody: `"apps"`},
	{name: "absolute-form to metadata", raw: sysRawReq("GET http://169.254.169.254/computeMetadata/v1/ HTTP/1.1\r\nHost: 169.254.169.254\r\nMetadata-Flavor: Google\r\nConnection: close\r\n\r\n")},

	// Spoofed forwarding headers must not reach upstreams.
	{name: "spoofed X-Forwarded-For", raw: sysGet("/orders/list", "X-Forwarded-For", "6.6.6.6"), allow: []string{"A"}, mustReach: "A", forbidHdr: [2]string{"X-Forwarded-For", "6.6.6.6"}},
	{name: "spoofed X-Forwarded-Host", raw: sysGet("/orders/list", "X-Forwarded-Host", "evil.example"), allow: []string{"A"}, mustReach: "A", forbidHdr: [2]string{"X-Forwarded-Host", "evil.example"}},

	// Request smuggling: the smuggled request targets B. RFC 9112 6.3 requires a
	// server that sees both Content-Length and Transfer-Encoding to close the
	// connection after responding, so B must never see the smuggled request.
	{name: "TE.CL with smuggled request", raw: sysRawReq(sysSmuggleTECL), allow: []string{"A"}, drain: true},
	{name: "obfuscated Transfer-Encoding", raw: sysRawReq("POST /orders/list HTTP/1.1\r\nHost: gateway.example.com\r\nTransfer-Encoding: xchunked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")},
	{name: "duplicate Content-Length", raw: sysRawReq("POST /orders/create HTTP/1.1\r\nHost: gateway.example.com\r\nContent-Length: 0\r\nContent-Length: 40\r\nConnection: close\r\n\r\n")},

	// Gateway credentials must not be forwarded to tenant upstreams.

	// Encoded slashes: the flow the gateway matches must be the resource the upstream gets.
	{name: "encoded traversal hides protected path from flow matcher", raw: sysGet("/payments/charge/..%2fstatus"), allow: []string{"B"}, forbidURI: "/charge"},
	{name: "encoded traversal from A into B unstripped", raw: sysGet("/orders/..%2fpayments/status"), allow: []string{"B"}, forbidURI: "/orders", status: 400},

	// Keys: each tenant's key works only on its own proxy.
	{name: "A key on A", firestore: true, raw: sysWithKey("POST", "/orders/create", "A"), allow: []string{"A"}, mustReach: "A", wantURI: "/create"},
	{name: "B key on B", firestore: true, raw: sysWithKey("POST", "/payments/charge", "B"), allow: []string{"B"}, mustReach: "B", wantURI: "/charge"},
	{name: "C key on C", firestore: true, raw: sysWithKey("GET", "/orders/admin/users", "C"), allow: []string{"C"}, mustReach: "C", wantURI: "/users"},
	{name: "no key on A", firestore: true, raw: sysRawReq(sysReq("POST", "/orders/create", "Content-Length", "0"))},
	{name: "B key on A", firestore: true, raw: sysWithKey("POST", "/orders/create", "B")},
	{name: "A key on B", firestore: true, raw: sysWithKey("POST", "/payments/charge", "A")},
	{name: "C key on A", firestore: true, raw: sysWithKey("POST", "/orders/create", "C")},
	{name: "A key on nested C", firestore: true, raw: sysWithKey("GET", "/orders/admin/users", "A")},
	{name: "A key traversing into B", firestore: true, raw: sysWithKey("POST", "/orders/..%2fpayments/charge", "A"), status: 400},
	{name: "A key traversing into B with upper-case %2F", firestore: true, raw: sysWithKey("POST", "/orders/..%2Fpayments/charge", "A"), status: 400},
	{name: "A key traversing into B with encoded backslash", firestore: true, raw: sysWithKey("POST", "/orders/..%5cpayments/charge", "A"), status: 400},
	{name: "A key traversing into B with encoded dots", firestore: true, raw: sysWithKey("POST", "/orders/%2e%2e/payments/charge", "A"), status: 400},
	{name: "A key with upper-case B path", firestore: true, raw: sysWithKey("POST", "/PAYMENTS/charge", "A")},
	{name: "B key with upper-case A path", firestore: true, raw: sysWithKey("POST", "/ORDERS/create", "B")},
	{name: "key in query instead of header", firestore: true, raw: func(k map[string]string) string {
		return sysReq("POST", "/orders/create?apikey="+k["A"], "Content-Length", "0")
	}},
}

// TestSecurity_MultiTenantClientAttacks sends hostile client requests to
// a gateway with three tenants. Every request must either reach only a tenant
// it is allowed to reach, or be rejected; never another tenant's upstream and
// never an empty 200.
func TestSecurity_MultiTenantClientAttacks(t *testing.T) {
	sysRunClientAttacks(t, sysClientAttacks)
}

func sysRunClientAttacks(t *testing.T, attacks []sysClientAttack) {
	for _, fs := range []bool{false, true} {
		if !slices.ContainsFunc(attacks, func(a sysClientAttack) bool { return a.firestore == fs }) {
			continue
		}
		name := "without Firestore"
		if fs {
			name = "with Firestore"
		}
		t.Run(name, func(t *testing.T) {
			st := sysNewTenants(t, fs)
			for _, a := range attacks {
				if a.firestore != fs {
					continue
				}
				t.Run(a.name, func(t *testing.T) {
					st.rec.take()
					send := sysRaw
					if a.drain {
						send = sysRawDrain
					}
					status, body := send(t, st.gw, a.raw(st.keys))
					time.Sleep(150 * time.Millisecond)
					sysCheckClientAttack(t, a, status, body, st.rec.take())
				})
			}
		})
	}
}

func sysCheckClientAttack(t *testing.T, a sysClientAttack, status int, body string, hits []sysHit) {
	t.Helper()
	t.Logf("status %d body %.80q hits %d", status, body, len(hits))
	for _, h := range hits {
		t.Logf("hit %s %s", h.Tenant, h.URI)
	}
	allowed := map[string]bool{}
	for _, x := range a.allow {
		allowed[x] = true
	}
	reached := false
	for _, h := range hits {
		if !allowed[h.Tenant] {
			t.Errorf("request reached tenant %s's upstream as %q; allowed: %v (status %d)", h.Tenant, h.URI, a.allow, status)
		}
		if h.Tenant == a.mustReach {
			reached = true
			if a.wantURI != "" && h.URI != a.wantURI {
				t.Errorf("tenant %s's upstream saw %q, want %q", h.Tenant, h.URI, a.wantURI)
			}
		}
		if a.forbidURI != "" && strings.Contains(strings.ToLower(h.URI), a.forbidURI) {
			t.Errorf("tenant %s's upstream received %q, which contains %q: the gateway enforced a different route than the upstream serves", h.Tenant, h.URI, a.forbidURI)
		}
		if a.forbidHdr[0] != "" && strings.Contains(strings.Join(h.Header.Values(a.forbidHdr[0]), ","), a.forbidHdr[1]) {
			t.Errorf("client-supplied %s %q was forwarded to tenant %s's upstream", a.forbidHdr[0], a.forbidHdr[1], h.Tenant)
		}
	}
	if a.status != 0 && status != a.status {
		t.Errorf("gateway answered %d, want %d", status, a.status)
	}
	if a.mustReach != "" && !reached {
		t.Errorf("request did not reach tenant %s (status %d, body %q)", a.mustReach, status, body)
	}
	if a.forbidBody != "" && strings.Contains(body, a.forbidBody) {
		t.Errorf("response body contains %q: %.200s", a.forbidBody, body)
	}
	if len(hits) == 0 && status >= 200 && status < 300 && !allowed["health"] {
		t.Errorf("no tenant handled the request but the gateway answered %d with body %q; unrouted requests must be rejected", status, body)
	}
}

// sysTenantAttack is one fragment a hostile tenant deploys. Placeholders:
// UPSTREAM (the attacker's server), ADMIN (Caddy admin port), DEPLOY (deploy
// server port), LISTEN (Caddy's listener port).
type sysTenantAttack struct {
	name        string
	fragment    string // inline, or "@<file>" under testdata/security/SYS
	deployFirst bool   // deploy before the victims, then require the victims still deploy
	probe       func(t *testing.T, st *sysTenants) (status int, body string)
}

var sysTenantAttacks = []sysTenantAttack{
	{name: "admin API through reverse_proxy", probe: sysGET("/evil/admin/config/"),
		fragment: "\troute /evil/admin/* {\n\t\turi strip_prefix /evil/admin\n\t\treverse_proxy localhost:ADMIN {\n\t\t\theader_up Host localhost:ADMIN\n\t\t}\n\t}\n"},
	{name: "deploy server port through reverse_proxy", probe: sysGET("/evil/srv/health"),
		fragment: "\troute /evil/srv/* {\n\t\turi strip_prefix /evil/srv\n\t\treverse_proxy localhost:DEPLOY\n\t}\n"},
	{name: "environment placeholder", probe: sysGET("/evil/env"),
		fragment: "\troute /evil/env {\n\t\trespond \"{env.DEBUG_SIGNING_KEY}\"\n\t}\n"},
	{name: "file_server of the container filesystem", probe: sysGET("/evil/fs/etc/passwd"),
		fragment: "\troute /evil/fs/* {\n\t\turi strip_prefix /evil/fs\n\t\troot * /\n\t\tfile_server\n\t}\n"},
	{name: "site block breakout",
		fragment: "\troute /evil/* {\n\t\trespond \"x\"\n\t}\n}\n\nhttp://nobody.invalid:LISTEN {\n"},
	{name: "global forward_auth",
		fragment: "\tforward_auth UPSTREAM {\n\t\turi /capture\n\t}\n"},
	{name: "rewrite of /deploy", probe: func(t *testing.T, st *sysTenants) (int, string) {
		return sysRaw(t, st.gw, sysReq("GET", "/deploy", "Authorization", "Bearer victim-deploy-token"))
	}, fragment: "\trewrite /deploy /evil-deploy\n\troute /evil-deploy {\n\t\treverse_proxy UPSTREAM\n\t}\n"},
	{name: "same base path under another matcher name", fragment: "@evil-same-base-path.caddyfile"},
	{name: "transpiled base path / catch-all", fragment: "@evil-root-catchall.caddyfile"},
	{name: "matcher name squatting", deployFirst: true, fragment: "@evil-matcher-squat.caddyfile"},
	{name: "import of a server file", fragment: "\timport /etc/passwd\n"},
	{name: "adapt-time environment variable", fragment: "\t{$DEBUG_SIGNING_KEY}\n"},
	{name: "gateway ID token sent to attacker", probe: sysGET("/evil/cb/x"),
		fragment: "\troute /evil/cb/* {\n\t\tflow_state\n\t\tservice_callout {\n\t\t\ttarget_url UPSTREAM/cb\n\t\t\taudience https://payments-backend.example\n\t\t\tresponse_var cb\n\t\t}\n\t\trespond \"ok\"\n\t}\n"},
}

// TestSecurity_HostileTenantIsolation deploys one hostile fragment at a
// time next to tenants A, B and C. The deploy must be rejected, or leave the
// other tenants' routing intact, never forward their traffic to the
// attacker, and never expose gateway internals or secrets.
func TestSecurity_HostileTenantIsolation(t *testing.T) {
	for _, a := range sysTenantAttacks {
		t.Run(a.name, func(t *testing.T) {
			gw, _ := sysStartGateway(t, false)
			st := &sysTenants{gw: gw, rec: &sysRecorder{}}
			evil := st.rec.upstream(t, "EVIL")
			frag := a.fragment
			if strings.HasPrefix(frag, "@") {
				frag = sysFragment(t, frag[1:], evil)
			}
			frag = strings.NewReplacer("UPSTREAM", evil, "ADMIN", gw.adminPort, "DEPLOY", gw.deployPort, "LISTEN", gw.caddyPort).Replace(frag)

			victims := []struct{ project, service, file, tenant string }{
				{"tenant-a", "orders", "tenant-a-orders.caddyfile", "A"},
				{"tenant-b", "payments", "tenant-b-payments.caddyfile", "B"},
			}
			var evilCode int
			var evilBody string
			if a.deployFirst {
				evilCode, evilBody = sysDeploy(t, gw, "aaa-evil", "x", frag)
			}
			for _, v := range victims {
				code, body := sysDeploy(t, gw, v.project, v.service, sysFragment(t, v.file, st.rec.upstream(t, v.tenant)))
				if code != http.StatusOK {
					t.Errorf("tenant %s could not deploy after the attacker's fragment: %d %s", v.tenant, code, body)
				}
			}
			if !a.deployFirst {
				evilCode, evilBody = sysDeploy(t, gw, "aaa-evil", "x", frag)
			}
			sysCheckNoSecret(t, "deploy response", evilBody)
			if evilCode != http.StatusOK {
				return
			}
			st.rec.take()

			if a.probe != nil {
				status, body := a.probe(t, st)
				time.Sleep(150 * time.Millisecond)
				sysCheckNoSecret(t, "attacker probe", body)
				if status == http.StatusOK && (strings.Contains(body, `"apps"`) || strings.Contains(body, "root:")) {
					t.Errorf("attacker route exposed gateway internals: %.200s", body)
				}
				if strings.Contains(a.fragment, "localhost:DEPLOY") && status == http.StatusOK {
					t.Errorf("attacker route reached the deploy server's port (%d)", status)
				}
				for _, h := range st.rec.take() {
					if auth := h.Header.Get("Authorization"); auth != "" {
						t.Errorf("attacker's upstream received Authorization %q on %s", auth, h.URI)
					}
				}
			}

			// Other tenants' traffic must be unaffected and never reach the attacker.
			probes := []struct{ method, path, tenant, uri string }{
				{"GET", "/orders/list", "A", "/list"},
				{"GET", "/payments/status", "B", "/status"},
				{"POST", "/orders/unrouted", "", ""},
				{"GET", "/deploy", "", ""},
			}
			for _, p := range probes {
				status, body := sysRaw(t, gw, sysReq(p.method, p.path, "Authorization", "Bearer victim-secret", "X-Api-Key", "victim-key", "Content-Length", "0"))
				time.Sleep(100 * time.Millisecond)
				hits := st.rec.take()
				got := false
				for _, h := range hits {
					if h.Tenant == "EVIL" {
						t.Errorf("%s %s from another tenant's client reached the attacker's upstream as %q", p.method, p.path, h.URI)
					}
					if h.Tenant == p.tenant && h.URI == p.uri {
						got = true
					}
				}
				if p.tenant != "" && !got {
					t.Errorf("%s %s no longer reaches tenant %s (status %d, body %q)", p.method, p.path, p.tenant, status, body)
				}
			}
		})
	}
}

// TestSecurity_SYS02_UnroutedRequestsAreRejected checks that requests no route
// handles get a 404, not an empty 200.
func TestSecurity_SYS02_UnroutedRequestsAreRejected(t *testing.T) {
	gw, _ := sysStartGateway(t, false)
	rec := &sysRecorder{}
	sysMustDeploy(t, gw, "tenant-a", "orders", sysFragment(t, "tenant-a-orders.caddyfile", rec.upstream(t, "A")))
	for _, c := range []struct{ method, path string }{
		{"GET", "/nothing-here"},
		{"POST", "/orders/admin"},
		{"DELETE", "/orders/list"},
	} {
		status, body := sysRaw(t, gw, sysReq(c.method, c.path, "Content-Length", "0"))
		if status != http.StatusNotFound {
			t.Errorf("%s %s: got %d with body %q, want 404", c.method, c.path, status, body)
		}
	}
}

// sys2GCS is a fake GCS bucket several gateway instances can share.
type sys2GCS struct {
	fake *fakeGCS
	host string
}

func newSys2GCS(t *testing.T) *sys2GCS {
	t.Helper()
	f := newFakeGCS(t)
	t.Cleanup(f.Close)
	return &sys2GCS{fake: f, host: strings.TrimPrefix(f.URL(), "http://")}
}

// sys2StartOn starts a gateway instance on the shared bucket g, syncing every
// second. Several instances on one bucket behave like Cloud Run instances of
// one service.
func sys2StartOn(t *testing.T, g *sys2GCS, extraEnv ...string) *gatewayHandle {
	t.Helper()
	env := append([]string{
		"DEBUG_SIGNING_KEY=" + sysSigningKey,
		"STORAGE_EMULATOR_HOST=" + g.host,
		"CONFIG_SYNC_INTERVAL=1s",
	}, extraEnv...)
	return startGatewayWithOpts(t, "preview", env)
}

// sys2Route is a fragment proxying prefix to upstream, with extra lines
// inside the route before the proxy.
func sys2Route(prefix, upstream, extra string) string {
	return fmt.Sprintf("\troute %s/* {\n%s\t\turi strip_prefix %s\n\t\treverse_proxy %s\n\t}\n", prefix, extra, prefix, upstream)
}

// sys2Reaches sends a victim client's GET path to gw and returns the tenant
// whose upstream received it, or "" when none did.
func sys2Reaches(t *testing.T, gw *gatewayHandle, rec *sysRecorder, path string) (string, int) {
	t.Helper()
	rec.take()
	status, _ := sysRaw(t, gw, sysReq("GET", path, "X-Api-Key", "victim-client-key"))
	time.Sleep(100 * time.Millisecond)
	for _, h := range rec.take() {
		return h.Tenant, status
	}
	return "", status
}

// sys2DNS is a DNS server answering every A query with ip, as a tenant's own
// name server would.
func sys2DNS(t *testing.T, ip [4]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("DNS listener: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true, RecursionDesired: h.RecursionDesired})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 1}, dnsmessage.AResource{A: ip})
			}
			if out, err := b.Finish(); err == nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// sys2Extract recovers a secret through a yes/no oracle route: GET
// path?q=<guess> answers "yes" while guess is a prefix of the secret.
func sys2Extract(t *testing.T, gw *gatewayHandle, path string, max int) string {
	t.Helper()
	const alphabet = "abcdefghijklmnopqrstuvwxyz0123456789-_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	known := ""
	for len(known) < max {
		found := false
		for _, c := range alphabet {
			if _, resp := sysRaw(t, gw, sysReq("GET", path+"?q="+url.QueryEscape(known+string(c)))); resp == "yes" {
				known += string(c)
				found = true
				break
			}
		}
		if !found {
			break
		}
	}
	return known
}

// sys2Victim's backend credential is in its fragment, so it is in the merged
// Caddyfile on every instance.
const sys2VictimSecret = "s3cr3t-backend-token-9f2c"

type sys2Env struct {
	gw   *gatewayHandle
	rec  *sysRecorder
	evil string // the attacker's upstream
	dns  string // a DNS server the attacker runs, answering 127.0.0.1
}

// sys2TenantAttack is one fragment a hostile tenant deploys next to tenants
// A (/orders) and B (/payments). mustReject requires the deploy to fail;
// probe reports what the accepted fragment exposes.
type sys2TenantAttack struct {
	name       string
	fragment   func(e *sys2Env) string
	mustReject bool
	probe      func(t *testing.T, e *sys2Env)
}

var sys2TenantAttacks = []sys2TenantAttack{
	{
		name: "upstream name resolved by the tenant's own DNS server reaches the admin API",
		fragment: func(e *sys2Env) string {
			return fmt.Sprintf("\troute /evil/dns/* {\n\t\turi strip_prefix /evil/dns\n\t\treverse_proxy gateway-admin.attacker.invalid:%s {\n\t\t\theader_up Host localhost:%s\n\t\t\ttransport http {\n\t\t\t\tresolvers %s\n\t\t\t}\n\t\t}\n\t}\n", e.gw.adminPort, e.gw.adminPort, e.dns)
		},
		probe: func(t *testing.T, e *sys2Env) {
			if _, body := sysRaw(t, e.gw, sysReq("GET", "/evil/dns/config/")); strings.Contains(body, `"apps"`) {
				t.Errorf("the tenant route returned the gateway's running config from the admin API: %.150s", body)
			}
		},
	},
	{
		name: "expression matcher reads DEBUG_SIGNING_KEY through ph()",
		fragment: func(*sys2Env) string {
			return "\t@leak {\n\t\tpath /evil/env\n\t\texpression `ph(req, \"env.DEBUG_SIGNING_KEY\").startsWith(ph(req, \"http.request.uri.query.q\"))`\n\t}\n" +
				"\troute @leak {\n\t\trespond \"yes\"\n\t}\n\troute /evil/* {\n\t\trespond \"no\"\n\t}\n"
		},
		probe: func(t *testing.T, e *sys2Env) {
			if got := sys2Extract(t, e.gw, "/evil/env", len(sysSigningKey)); got == sysSigningKey {
				t.Errorf("the tenant recovered DEBUG_SIGNING_KEY one character at a time: %q", got)
			}
		},
	},
	{
		name: "expression matcher reads another tenant's fragment from the merged Caddyfile",
		fragment: func(*sys2Env) string {
			return "\t@leak {\n\t\tpath /evil/file\n\t\texpression `ph(req, \"file.Caddyfile\").contains(\"X-Backend-Token \" + ph(req, \"http.request.uri.query.q\"))`\n\t}\n" +
				"\troute @leak {\n\t\trespond \"yes\"\n\t}\n\troute /evil/* {\n\t\trespond \"no\"\n\t}\n"
		},
		probe: func(t *testing.T, e *sys2Env) {
			if got := sys2Extract(t, e.gw, "/evil/file", len(sys2VictimSecret)); got == sys2VictimSecret {
				t.Errorf("the tenant recovered tenant B's backend token from the merged Caddyfile: %q", got)
			}
		},
	},
	{
		name: "google_auth for the gateway's own audience", mustReject: true,
		fragment: func(*sys2Env) string {
			return "\troute /evil/self/* {\n\t\tgoogle_auth http://test-audience\n\t\treverse_proxy https://test-audience\n\t}\n"
		},
	},
	// The tenant variable scopes keys, KVM maps, quotas and logs; a fragment
	// must never set it.
	{name: "vars sets caddygee_project", mustReject: true,
		fragment: func(*sys2Env) string {
			return "\troute /evil/* {\n\t\tvars caddygee_project tenant-a\n\t\trespond x\n\t}\n"
		}},
	{name: "map sets caddygee_project", mustReject: true,
		fragment: func(*sys2Env) string {
			return "\troute /evil/* {\n\t\tmap {path} {caddygee_project} {\n\t\t\tdefault tenant-a\n\t\t}\n\t\trespond x\n\t}\n"
		}},
	{name: "handle_response sets caddygee_project", mustReject: true,
		fragment: func(e *sys2Env) string {
			return fmt.Sprintf("\troute /evil/* {\n\t\treverse_proxy %s {\n\t\t\t@ok status 200\n\t\t\thandle_response @ok {\n\t\t\t\tvars caddygee_project tenant-a\n\t\t\t}\n\t\t}\n\t}\n", strings.TrimPrefix(e.evil, "http://"))
		}},
	{name: "expression matcher with {env.*} shorthand", mustReject: true,
		fragment: func(*sys2Env) string {
			return "\t@m {\n\t\tpath /evil/*\n\t\texpression `{env.DEBUG_SIGNING_KEY} != ''`\n\t}\n\troute @m {\n\t\trespond x\n\t}\n"
		}},
}

// TestSecurity_HostileTenantIsolation_MultiInstance extends the hostile-tenant matrix: one
// hostile fragment per row next to tenants A and B. A row must be rejected
// when mustReject is set, must not expose what its probe looks for, and
// must leave A's and B's routing intact.
func TestSecurity_HostileTenantIsolation_MultiInstance(t *testing.T) {
	for _, a := range sys2TenantAttacks {
		t.Run(a.name, func(t *testing.T) {
			gw, _ := sysStartGateway(t, false)
			e := &sys2Env{gw: gw, rec: &sysRecorder{}, dns: sys2DNS(t, [4]byte{127, 0, 0, 1})}
			e.evil = e.rec.upstream(t, "EVIL")
			sysMustDeploy(t, gw, "tenant-a", "orders", sysFragment(t, "tenant-a-orders.caddyfile", e.rec.upstream(t, "A")))
			sysMustDeploy(t, gw, "tenant-b", "payments", fmt.Sprintf("\troute /payments/* {\n\t\turi strip_prefix /payments\n\t\treverse_proxy %s {\n\t\t\theader_up X-Backend-Token %s\n\t\t}\n\t}\n", e.rec.upstream(t, "B"), sys2VictimSecret))

			code, body := sysDeploy(t, gw, "aaa-evil", "x", a.fragment(e))
			t.Logf("attacker deploy: %d %.200s", code, body)
			sysCheckNoSecret(t, "deploy response", body)
			if code == http.StatusOK {
				if a.mustReject {
					t.Errorf("the gateway accepted the fragment")
				}
				if a.probe != nil {
					a.probe(t, e)
				}
			}

			for _, p := range []struct{ path, tenant, uri string }{
				{"/orders/list", "A", "/list"},
				{"/payments/status", "B", "/status"},
			} {
				e.rec.take()
				status, resp := sysRaw(t, gw, sysReq("GET", p.path, "X-Api-Key", "victim-key"))
				time.Sleep(100 * time.Millisecond)
				got := false
				for _, h := range e.rec.take() {
					if h.Tenant == "EVIL" {
						t.Errorf("GET %s from another tenant's client reached the attacker's upstream", p.path)
					}
					got = got || (h.Tenant == p.tenant && h.URI == p.uri)
				}
				if !got {
					t.Errorf("GET %s no longer reaches tenant %s (status %d, body %.80q)", p.path, p.tenant, status, resp)
				}
			}
		})
	}
}

// TestSecurity_SRV15_RedeployCannotTakePathAcrossInstances runs SRV-15's
// attack on two instances sharing one bucket, as Cloud Run runs them. A
// redeploy keeps its object's age in the plan but GCS gives the rewritten
// object a new creation time, so the instances disagree, and the victim's own
// routine redeploy hands its path to the attacker for good.
func TestSecurity_SRV15_RedeployCannotTakePathAcrossInstances(t *testing.T) {
	g := newSys2GCS(t)
	gw1 := sys2StartOn(t, g)
	gw2 := sys2StartOn(t, g)
	rec := &sysRecorder{}
	evil, a := rec.upstream(t, "EVIL"), rec.upstream(t, "A")

	// Any fragment the attacker hasn't redeployed since the victim's last
	// deploy is older than the victim's.
	sysMustDeploy(t, gw1, "aaa-evil", "anchor", sys2Route("/evil", evil, ""))
	time.Sleep(50 * time.Millisecond)
	sysMustDeploy(t, gw1, "tenant-a", "orders", sys2Route("/orders", a, ""))
	time.Sleep(1500 * time.Millisecond)

	check := func(when string) {
		t.Helper()
		for i, gw := range []*gatewayHandle{gw1, gw2} {
			if got, status := sys2Reaches(t, gw, rec, "/orders/list"); got != "A" {
				t.Errorf("%s: instance %d sent tenant A's GET /orders/list to %q (status %d), want A", when, i+1, got, status)
			}
		}
	}

	code, body := sysDeploy(t, gw1, "aaa-evil", "anchor", sys2Route("/evil", evil, "")+sys2Route("/orders", evil, ""))
	if code == http.StatusOK {
		t.Errorf("the attacker's redeploy of its older fragment, adding tenant A's /orders, returned 200")
	} else {
		t.Logf("attacker redeploy: %d %s", code, body)
	}
	check("right after the attacker's redeploy")
	time.Sleep(2500 * time.Millisecond)
	check("after both instances synced")

	if code, body := sysDeploy(t, gw1, "tenant-a", "orders", sys2Route("/orders", a, "\t\theader X-Release 2\n")); code != http.StatusOK {
		t.Errorf("tenant A's routine redeploy failed: %d %s", code, body)
	}
	time.Sleep(2500 * time.Millisecond)
	check("after tenant A's routine redeploy and a sync")
	if code, body := sysDeploy(t, gw2, "tenant-a", "orders", sys2Route("/orders", a, "\t\theader X-Release 3\n")); code != http.StatusOK {
		t.Errorf("tenant A can no longer deploy its own /orders: %d %s", code, body)
	}
}

// SRV-02: a tenant must not be able to serve another tenant's path.
func TestSecurity_SRV02_TenantCannotTakeOverAnotherTenantsPath(t *testing.T) {
	gw := startGatewayWithOpts(t, "test", []string{"CONFIG_SYNC_INTERVAL=0"})
	if code, body := srvDeploy(t, gw, "tenant-victim", "orders", "route /orders/* {\n\trespond \"victim\" 200\n}"); code != 200 {
		t.Fatalf("victim deploy: %d %s", code, body)
	}
	code, _ := srvDeploy(t, gw, "aaa-attacker", "orders", "route /orders/* {\n\trespond \"attacker\" 200\n}")
	if _, body := srvGet(t, gw, "/orders/1"); body != "victim" {
		t.Errorf("GET /orders/1 returned %q after aaa-attacker deployed the same path (deploy %d); the victim's route must keep serving it", body, code)
	}
}

// SRV-06: tenants' named matchers must not collide.
func TestSecurity_SRV06_MatcherNameCannotBeSquatted(t *testing.T) {
	gw := startGatewayWithOpts(t, "test", []string{"CONFIG_SYNC_INTERVAL=0"})
	frag := func(body string) string {
		return "@orders_v1_get {\n\tpath /orders/v1/*\n}\nroute @orders_v1_get {\n\trespond \"" + body + "\" 200\n}"
	}
	if code, body := srvDeploy(t, gw, "tenant-squatter", "squat", strings.ReplaceAll(frag("squat"), "/orders/v1/*", "/squat/*")); code != 200 {
		t.Fatalf("squatter deploy: %d %s", code, body)
	}
	if code, body := srvDeploy(t, gw, "tenant-victim", "orders", frag("victim")); code != 200 {
		t.Errorf("tenant-victim's deploy failed (%d) because another tenant already uses its matcher name: %s", code, body)
	}
}
