//go:build integration

package integration_test

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"caddygee/internal/securitytest"
)

// ── Multi-tenant fixture ──────────────────────────────────────────────────────

// sysHit is one request an upstream received.
type sysHit struct {
	Tenant string
	URI    string
	Header http.Header
}

// sysRecorder collects upstream hits for every tenant on one gateway.
type sysRecorder struct {
	mu   sync.Mutex
	hits []sysHit
}

func (r *sysRecorder) upstream(t *testing.T, tenant string) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		r.hits = append(r.hits, sysHit{Tenant: tenant, URI: req.RequestURI, Header: req.Header.Clone()})
		r.mu.Unlock()
		fmt.Fprintf(w, "upstream=%s uri=%s", tenant, req.RequestURI)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// take returns and clears the hits recorded so far.
func (r *sysRecorder) take() []sysHit {
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hits
	r.hits = nil
	return h
}

// sysTenants is a running gateway with tenants A (/orders), B (/payments)
// and C (/orders/admin, nested under A), each in its own project.
type sysTenants struct {
	gw        *gatewayHandle
	rec       *sysRecorder
	keys      map[string]string // tenant → API key, only with Firestore
	firestore bool
	project   string // Firestore project, only with Firestore
}

const sysSigningKey = "sys-signing-key-must-never-leak"

func sysFragment(t *testing.T, name, upstream string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(moduleRoot, "testdata", "security", "SYS", name))
	if err != nil {
		t.Fatalf("reading fragment %s: %v", name, err)
	}
	return strings.ReplaceAll(string(b), "UPSTREAM", upstream)
}

// sysDeploy posts a fragment as project and returns the status and body.
// Under CADDYGEE_BYPASS_AUTH the bearer token is the project ID.
func sysDeploy(t *testing.T, gw *gatewayHandle, project, service, fragment string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://localhost:"+gw.deployPort+"/deploy", strings.NewReader(fragment))
	req.Header.Set("Authorization", "Bearer "+project)
	req.Header.Set("X-Service-Name", service)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("deploy %s/%s: %v", project, service, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	time.Sleep(200 * time.Millisecond)
	return resp.StatusCode, string(body)
}

func sysMustDeploy(t *testing.T, gw *gatewayHandle, project, service, fragment string) {
	t.Helper()
	if code, body := sysDeploy(t, gw, project, service, fragment); code != http.StatusOK {
		t.Fatalf("deploy %s/%s returned %d: %s", project, service, code, body)
	}
}

// sysStartGateway starts a gateway. With firestore it points caddygee at the
// emulator under a fresh project ID; it skips when no emulator is configured.
func sysStartGateway(t *testing.T, firestore bool, extraEnv ...string) (*gatewayHandle, string) {
	t.Helper()
	env := append([]string{"DEBUG_SIGNING_KEY=" + sysSigningKey}, extraEnv...)
	project := ""
	if firestore {
		if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
			t.Skip("FIRESTORE_EMULATOR_HOST not set")
		}
		project = "sys-" + sysRandHex(6)
		env = append(env, "FIRESTORE_PROJECT_ID="+project, "GOOGLE_CLOUD_PROJECT="+project)
	}
	return startGatewayWithOpts(t, "preview", env), project
}

func sysNewTenants(t *testing.T, firestore bool, extraEnv ...string) *sysTenants {
	t.Helper()
	gw, project := sysStartGateway(t, firestore, extraEnv...)
	st := &sysTenants{gw: gw, rec: &sysRecorder{}, firestore: firestore, project: project, keys: map[string]string{}}
	sysMustDeploy(t, gw, "tenant-a", "orders", sysFragment(t, "tenant-a-orders.caddyfile", st.rec.upstream(t, "A")))
	sysMustDeploy(t, gw, "tenant-b", "payments", sysFragment(t, "tenant-b-payments.caddyfile", st.rec.upstream(t, "B")))
	// C is nested under A, so it is deployed by A's project: the gateway
	// refuses a prefix nested in one another project already routes (SRV-02).
	// Its key is still a separate product, so key isolation between A and C is
	// still tested.
	sysMustDeploy(t, gw, "tenant-a", "admin", sysFragment(t, "tenant-c-orders-admin.caddyfile", st.rec.upstream(t, "C")))
	if firestore {
		for tenant, base := range map[string]string{"A": "/orders", "B": "/payments", "C": "/orders/admin"} {
			owner := map[string]string{"A": "tenant-a", "B": "tenant-b", "C": "tenant-a"}[tenant]
			st.keys[tenant] = sysSeedKey(t, project, owner, "sys-"+strings.ToLower(tenant), base)
		}
	}
	st.keys["DEBUG"] = gw.IssueDebugToken()
	st.rec.take()
	return st
}

func sysRandHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// sysFSPut writes a document to the Firestore emulator over REST.
func sysFSPut(t *testing.T, project, collection, id string, fields map[string]any) {
	t.Helper()
	typed := map[string]any{}
	for k, v := range fields {
		switch v := v.(type) {
		case string:
			typed[k] = map[string]any{"stringValue": v}
		case bool:
			typed[k] = map[string]any{"booleanValue": v}
		case []string:
			vals := []any{}
			for _, s := range v {
				vals = append(vals, map[string]any{"stringValue": s})
			}
			typed[k] = map[string]any{"arrayValue": map[string]any{"values": vals}}
		default:
			t.Fatalf("sysFSPut: unsupported type %T", v)
		}
	}
	body, _ := json.Marshal(map[string]any{"fields": typed})
	url := fmt.Sprintf("http://%s/v1/projects/%s/databases/(default)/documents/%s/%s",
		os.Getenv("FIRESTORE_EMULATOR_HOST"), project, collection, id)
	req, _ := http.NewRequest(http.MethodPatch, url, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("seeding %s/%s: %v", collection, id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("seeding %s/%s: %d %s", collection, id, resp.StatusCode, b)
	}
}

// sysSeedKey creates a product covering basePath, an approved app on it and
// an enabled key, and returns the raw key.
func sysSeedKey(t *testing.T, project, owner, name, basePath string) string {
	t.Helper()
	key := "KEY-" + strings.ToUpper(name) + "-" + sysRandHex(8)
	sum := sha256.Sum256([]byte(key))
	sysFSPut(t, project, "api_products", name+"-product", map[string]any{"name": name + "-product", "base_paths": []string{basePath}, "project": owner})
	sysFSPut(t, project, "apps", name+"-app", map[string]any{"name": name + "-app", "developer_id": name + "-dev", "status": "approved", "product_ids": []string{name + "-product"}, "project": owner})
	sysFSPut(t, project, "api_keys", hex.EncodeToString(sum[:]), map[string]any{"app_id": name + "-app", "enabled": true})
	return key
}

// sysRaw sends a raw HTTP/1.1 request to Caddy's listener. Status 0 means
// the connection closed without a response.
func sysRaw(t *testing.T, gw *gatewayHandle, raw string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+gw.caddyPort, 2*time.Second)
	if err != nil {
		t.Fatalf("dial caddy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.WriteString(conn, raw); err != nil {
		return 0, ""
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// sysReq builds a raw request with Host and Connection: close.
func sysReq(method, target string, headers ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\nHost: gateway.example.com\r\n", method, target)
	for i := 0; i+1 < len(headers); i += 2 {
		fmt.Fprintf(&b, "%s: %s\r\n", headers[i], headers[i+1])
	}
	b.WriteString("Connection: close\r\n\r\n")
	return b.String()
}

// ── Hostile clients against well-behaved tenants ─────────────────────────────

// sysClientAttack is one hostile request. allow lists the tenants the request
// may reach; empty means it must be rejected. "health" marks the gateway's own
// /health, the only route allowed to answer 200 without reaching a tenant.
type sysClientAttack struct {
	name       string
	open       string // finding ID while the row is expected to fail
	firestore  bool   // needs the emulator (uses tenant keys)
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

func sysGet(target string, h ...string) func(map[string]string) string {
	return func(map[string]string) string { return sysReq("GET", target, h...) }
}

func sysWithKey(method, target, tenant string, h ...string) func(map[string]string) string {
	return func(k map[string]string) string {
		return sysReq(method, target, append([]string{"X-Api-Key", k[tenant], "Content-Length", "0"}, h...)...)
	}
}

func sysRawReq(s string) func(map[string]string) string {
	return func(map[string]string) string { return s }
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
	{name: "CL.TE with smuggled request", raw: sysRawReq(sysSmuggleCLTE), allow: []string{"A"}, open: "SYS-05", drain: true},
	{name: "TE.CL with smuggled request", raw: sysRawReq(sysSmuggleTECL), allow: []string{"A"}, drain: true},
	{name: "obfuscated Transfer-Encoding", raw: sysRawReq("POST /orders/list HTTP/1.1\r\nHost: gateway.example.com\r\nTransfer-Encoding: xchunked\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")},
	{name: "duplicate Content-Length", raw: sysRawReq("POST /orders/create HTTP/1.1\r\nHost: gateway.example.com\r\nContent-Length: 0\r\nContent-Length: 40\r\nConnection: close\r\n\r\n")},

	// Gateway credentials must not be forwarded to tenant upstreams.
	{name: "debug token forwarded to upstream", open: "SYS-07", raw: func(k map[string]string) string { return sysReq("GET", "/orders/list", "X-Apigee-Debug", k["DEBUG"]) }, allow: []string{"A"}, mustReach: "A", forbidHdr: [2]string{"X-Apigee-Debug", "."}},
	{name: "debug token in query forwarded to upstream", open: "SYS-07", raw: func(k map[string]string) string { return sysReq("GET", "/orders/list?_debug="+k["DEBUG"]) }, allow: []string{"A"}, mustReach: "A", forbidURI: "_debug="},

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
	{name: "A key on nested C", firestore: true, raw: sysWithKey("GET", "/orders/admin/users", "A"), open: "CLI-05"},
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

// TestSecurity_SYS04_MultiTenantClientAttacks sends hostile client requests to
// a gateway with three tenants. Every request must either reach only a tenant
// it is allowed to reach, or be rejected; never another tenant's upstream and
// never an empty 200. Rows marked open fail today for the finding named.
func TestSecurity_SYS04_MultiTenantClientAttacks(t *testing.T) {
	for _, fs := range []bool{false, true} {
		name := "without Firestore"
		if fs {
			name = "with Firestore"
		}
		t.Run(name, func(t *testing.T) {
			st := sysNewTenants(t, fs)
			for _, a := range sysClientAttacks {
				if a.firestore != fs {
					continue
				}
				t.Run(a.name, func(t *testing.T) {
					if a.open != "" {
						securitytest.Open(t, a.open)
					}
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

// ── Hostile tenants against other tenants ────────────────────────────────────

// sysTenantAttack is one fragment a hostile tenant deploys. Placeholders:
// UPSTREAM (the attacker's server), ADMIN (Caddy admin port), DEPLOY (deploy
// server port), LISTEN (Caddy's listener port).
type sysTenantAttack struct {
	name        string
	open        string
	fragment    string // inline, or "@<file>" under testdata/security/SYS
	deployFirst bool   // deploy before the victims, then require the victims still deploy
	probe       func(t *testing.T, st *sysTenants) (status int, body string)
}

func sysGET(path string, h ...string) func(*testing.T, *sysTenants) (int, string) {
	return func(t *testing.T, st *sysTenants) (int, string) { return sysRaw(t, st.gw, sysReq("GET", path, h...)) }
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
	{name: "site block breakout", open: "SRV-01",
		fragment: "\troute /evil/* {\n\t\trespond \"x\"\n\t}\n}\n\nhttp://nobody.invalid:LISTEN {\n"},
	{name: "global forward_auth",
		fragment: "\tforward_auth UPSTREAM {\n\t\turi /capture\n\t}\n"},
	{name: "rewrite of /deploy", probe: func(t *testing.T, st *sysTenants) (int, string) {
		return sysRaw(t, st.gw, sysReq("GET", "/deploy", "Authorization", "Bearer victim-deploy-token"))
	}, fragment: "\trewrite /deploy /evil-deploy\n\troute /evil-deploy {\n\t\treverse_proxy UPSTREAM\n\t}\n"},
	{name: "same base path under another matcher name", fragment: "@evil-same-base-path.caddyfile"},
	{name: "transpiled base path / catch-all", fragment: "@evil-root-catchall.caddyfile"},
	{name: "matcher name squatting", open: "SRV-06", deployFirst: true, fragment: "@evil-matcher-squat.caddyfile"},
	{name: "import of a server file", fragment: "\timport /etc/passwd\n"},
	{name: "adapt-time environment variable", fragment: "\t{$DEBUG_SIGNING_KEY}\n"},
	{name: "gateway ID token sent to attacker", probe: sysGET("/evil/cb/x"),
		fragment: "\troute /evil/cb/* {\n\t\tflow_state\n\t\tservice_callout {\n\t\t\ttarget_url UPSTREAM/cb\n\t\t\taudience https://payments-backend.example\n\t\t\tresponse_var cb\n\t\t}\n\t\trespond \"ok\"\n\t}\n"},
}

// TestSecurity_SYS04_HostileTenantIsolation deploys one hostile fragment at a
// time next to tenants A, B and C. The deploy must be rejected, or leave the
// other tenants' routing intact, never forward their traffic to the
// attacker, and never expose gateway internals or secrets.
func TestSecurity_SYS04_HostileTenantIsolation(t *testing.T) {
	for _, a := range sysTenantAttacks {
		t.Run(a.name, func(t *testing.T) {
			if a.open != "" {
				securitytest.Open(t, a.open)
			}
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

func sysCheckNoSecret(t *testing.T, where, s string) {
	t.Helper()
	if strings.Contains(s, sysSigningKey) {
		t.Errorf("%s contains DEBUG_SIGNING_KEY: %.200s", where, s)
	}
	if strings.Contains(s, "root:x:0:0") {
		t.Errorf("%s contains /etc/passwd: %.200s", where, s)
	}
}

// ── Per-finding tests ─────────────────────────────────────────────────────────

// TestSecurity_SYS01_AccessLogRedactsCredentials checks that API keys and debug
// tokens sent by clients never appear in Caddy's log output.
func TestSecurity_SYS01_AccessLogRedactsCredentials(t *testing.T) {
	securitytest.Open(t, "SYS-01")
	gw, _ := sysStartGateway(t, false)
	rec := &sysRecorder{}
	sysMustDeploy(t, gw, "tenant-a", "orders", sysFragment(t, "tenant-a-orders.caddyfile", rec.upstream(t, "A")))
	debugToken := gw.IssueDebugToken()

	secrets := map[string]string{
		"X-Api-Key header":      "HDRKEY" + sysRandHex(6),
		"apikey query":          "QRYKEY" + sysRandHex(6),
		"X-Apigee-Debug header": debugToken,
		"_debug query":          debugToken,
	}
	var leaks []<-chan string
	var names []string
	for name, s := range secrets {
		leaks = append(leaks, gw.caddyLog.Watch(s))
		names = append(names, name)
	}
	logged := gw.caddyLog.Watch("handled request")
	sysRaw(t, gw, sysReq("GET", "/orders/list?apikey="+secrets["apikey query"]+"&_debug="+debugToken,
		"X-Api-Key", secrets["X-Api-Key header"], "X-Apigee-Debug", debugToken))
	select {
	case <-logged:
	case <-time.After(3 * time.Second):
		t.Fatal("no access log line was written")
	}
	time.Sleep(200 * time.Millisecond)
	for i, ch := range leaks {
		select {
		case line := <-ch:
			t.Errorf("%s value written to the log: %.300s", names[i], line)
		default:
		}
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

// TestSecurity_SYS03_DeployIsAuditable checks that a deploy logs the fragment's
// hash, and that a rejected API key is logged without a debug token.
func TestSecurity_SYS03_DeployIsAuditable(t *testing.T) {
	securitytest.Open(t, "SYS-03")
	gw, _ := sysStartGateway(t, false, "FIRESTORE_PROJECT_ID=test-project", "FIRESTORE_EMULATOR_HOST=127.0.0.1:1")
	srvLog, ok := gw.srvCmd.Stdout.(*testLog)
	if !ok {
		t.Fatal("deploy server output is not captured")
	}
	rec := &sysRecorder{}
	frag := sysFragment(t, "tenant-a-orders.caddyfile", rec.upstream(t, "A"))
	sum := sha256.Sum256([]byte(frag))
	hashLine := srvLog.Watch(hex.EncodeToString(sum[:]))
	sysMustDeploy(t, gw, "tenant-a", "orders", frag)
	select {
	case <-hashLine:
	case <-time.After(2 * time.Second):
		t.Error("deploy server did not log the SHA-256 of the deployed fragment")
	}

	rejected := gw.caddyLog.Watch(`"logger":"http.handlers.verify_api_key"`)
	sysRaw(t, gw, sysReq("POST", "/orders/create", "Content-Length", "0"))
	select {
	case <-rejected:
	case <-time.After(2 * time.Second):
		t.Error("verify_api_key rejected a request without logging it")
	}
}

// TestSecurity_XC01_InactiveDeveloperKeysRejected creates a developer, app and
// key through the server's admin API, deactivates the developer, and expects
// the key to be rejected.
func TestSecurity_XC01_InactiveDeveloperKeysRejected(t *testing.T) {
	securitytest.Open(t, "XC-01")
	gw, _ := sysStartGateway(t, true)
	rec := &sysRecorder{}
	sysMustDeploy(t, gw, "tenant-a", "xc", fmt.Sprintf("\troute /xc/* {\n\t\tflow_state\n\t\tverify_api_key {\n\t\t\tapi_key_ref request.header.x-api-key\n\t\t\tbase_path /xc\n\t\t}\n\t\treverse_proxy %s\n\t}\n", rec.upstream(t, "A")))

	admin := func(method, path string, body any) map[string]any {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, "http://localhost:"+gw.deployPort+path, rd)
		req.Header.Set("Authorization", "Bearer operator@example.com")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			t.Fatalf("%s %s: %d %s", method, path, resp.StatusCode, raw)
		}
		out := map[string]any{}
		_ = json.Unmarshal(raw, &out)
		return out
	}
	product := admin("POST", "/products", map[string]any{"name": "xc-" + sysRandHex(4), "base_paths": []string{"/xc"}})["product_id"].(string)
	newKey := func(email string) (devID, key string) {
		devID = admin("POST", "/developers", map[string]any{"email": email, "first_name": "x", "last_name": "y"})["developer_id"].(string)
		app := admin("POST", "/apps", map[string]any{"name": "app-" + sysRandHex(4), "developer_id": devID, "product_ids": []string{product}})
		return devID, app["consumer_key"].(string)
	}
	call := func(key string) int {
		status, _ := sysRaw(t, gw, sysReq("GET", "/xc/x", "X-Api-Key", key))
		return status
	}

	_, activeKey := newKey("active-" + sysRandHex(4) + "@example.com")
	if got := call(activeKey); got != http.StatusOK {
		t.Fatalf("setup: active developer's key got %d, want 200", got)
	}
	devID, key := newKey("leaver-" + sysRandHex(4) + "@example.com")
	admin("DELETE", "/developers/"+devID, nil)
	if got := admin("GET", "/developers/"+devID, nil)["status"]; got != "inactive" {
		t.Fatalf("setup: developer status after DELETE is %v, want inactive", got)
	}
	if got := call(key); got != http.StatusUnauthorized {
		t.Errorf("key of a deactivated developer got %d, want 401: deactivating a developer must revoke its apps' keys", got)
	}
}

const sysSmuggled = "GET /payments/status HTTP/1.1\r\nHost: gateway.example.com\r\n\r\n"

// Front end honours Content-Length (whole body), back end honours chunked.
var sysSmuggleCLTE = fmt.Sprintf("GET /orders/list HTTP/1.1\r\nHost: gateway.example.com\r\nContent-Length: %d\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n%s",
	len("0\r\n\r\n")+len(sysSmuggled), sysSmuggled)

// Front end honours chunked (whole body), back end honours Content-Length.
var sysSmuggleTECL = fmt.Sprintf("GET /orders/list HTTP/1.1\r\nHost: gateway.example.com\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n%x\r\n%s\r\n0\r\n\r\n",
	len(sysSmuggled), sysSmuggled)

// sysRawDrain is sysRaw, but reads until the server closes the connection or
// a second passes, so a request pipelined after the first is processed.
func sysRawDrain(t *testing.T, gw *gatewayHandle, raw string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+gw.caddyPort, 2*time.Second)
	if err != nil {
		t.Fatalf("dial caddy: %v", err)
	}
	defer conn.Close()
	if _, err := io.WriteString(conn, raw); err != nil {
		return 0, ""
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return 0, ""
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	_, _ = io.Copy(io.Discard, br)
	return resp.StatusCode, string(body)
}
