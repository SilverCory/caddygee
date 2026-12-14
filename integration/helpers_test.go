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
)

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

func sysGET(path string, h ...string) func(*testing.T, *sysTenants) (int, string) {
	return func(t *testing.T, st *sysTenants) (int, string) { return sysRaw(t, st.gw, sysReq("GET", path, h...)) }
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

const sysSmuggled = "GET /payments/status HTTP/1.1\r\nHost: gateway.example.com\r\n\r\n"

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
