package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"

	"caddygee/internal/securitytest"
)

// ─── Harness ─────────────────────────────────────────────────────────────────

var (
	srvBuildOnce sync.Once
	srvBuildDir  string
	srvBuildErr  error
)

// srvBinaries builds the custom caddy and caddygee-server binaries once per test run.
func srvBinaries(t testing.TB) (caddyBin, serverBin string) {
	t.Helper()
	srvBuildOnce.Do(func() {
		out, err := exec.Command("go", "env", "GOMOD").Output()
		if err != nil {
			srvBuildErr = err
			return
		}
		root := filepath.Dir(strings.TrimSpace(string(out)))
		srvBuildDir, srvBuildErr = os.MkdirTemp("", "caddygee-srv-sec-*")
		if srvBuildErr != nil {
			return
		}
		for name, pkg := range map[string]string{"caddy": "./cmd/caddy", "caddygee-server": "./cmd/caddygee-server"} {
			cmd := exec.Command("go", "build", "-o", filepath.Join(srvBuildDir, name), pkg)
			cmd.Dir = root
			if b, err := cmd.CombinedOutput(); err != nil {
				srvBuildErr = fmt.Errorf("building %s: %v\n%s", pkg, err, b)
				return
			}
		}
	})
	if srvBuildErr != nil {
		t.Fatalf("building binaries: %v", srvBuildErr)
	}
	return filepath.Join(srvBuildDir, "caddy"), filepath.Join(srvBuildDir, "caddygee-server")
}

// srvFakeGCS is a minimal GCS JSON/XML API fake, enough for the storage client
// used by caddygee-server when STORAGE_EMULATOR_HOST is set. Like GCS, every
// write is a new generation with a new timeCreated and the custom metadata
// sent with it.
type srvFakeGCS struct {
	mu      sync.Mutex
	objects map[string][]byte // "bucket/name"
	gens    map[string]int64
	created map[string]time.Time
	meta    map[string]map[string]string
	nextGen int64
	srv     *httptest.Server
}

func newSrvFakeGCS(t testing.TB) *srvFakeGCS {
	f := &srvFakeGCS{}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *srvFakeGCS) put(bucket, name, content string) {
	f.putObject(bucket, name, content, nil, time.Now())
}

// putObject stores an object with the given metadata and timeCreated.
func (f *srvFakeGCS) putObject(bucket, name, content string, meta map[string]string, created time.Time) int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.objects == nil {
		f.objects, f.gens = map[string][]byte{}, map[string]int64{}
	}
	if f.created == nil {
		f.created, f.meta = map[string]time.Time{}, map[string]map[string]string{}
	}
	f.nextGen++
	k := bucket + "/" + name
	f.objects[k] = []byte(content)
	f.gens[k] = f.nextGen
	f.created[k] = created
	f.meta[k] = meta
	return f.nextGen
}

func (f *srvFakeGCS) get(bucket, name string) (string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, ok := f.objects[bucket+"/"+name]
	return string(b), ok
}

// metadata returns an object's custom metadata.
func (f *srvFakeGCS) metadata(bucket, name string) map[string]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.meta[bucket+"/"+name]
}

type srvFakeObject struct {
	Name        string            `json:"name"`
	Bucket      string            `json:"bucket"`
	Generation  string            `json:"generation"`
	TimeCreated string            `json:"timeCreated"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

// object describes an object. Caller holds f.mu.
func (f *srvFakeGCS) object(bucket, name string) srvFakeObject {
	k := bucket + "/" + name
	return srvFakeObject{name, bucket, fmt.Sprint(f.gens[k]), f.created[k].UTC().Format(time.RFC3339Nano), f.meta[k]}
}

func (f *srvFakeGCS) handle(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.HasPrefix(p, "/upload/storage/v1/b/") && r.Method == http.MethodPost:
		bucket := strings.TrimSuffix(strings.TrimPrefix(p, "/upload/storage/v1/b/"), "/o")
		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		meta, err := mr.NextPart()
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		var m struct {
			Name     string
			Metadata map[string]string
		}
		_ = json.NewDecoder(meta).Decode(&m)
		data, err := mr.NextPart()
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		content, _ := io.ReadAll(data)
		f.putObject(bucket, m.Name, string(content), m.Metadata, time.Now())
		f.mu.Lock()
		obj := f.object(bucket, m.Name)
		f.mu.Unlock()
		json.NewEncoder(w).Encode(obj)
	case strings.HasPrefix(p, "/storage/v1/b/"):
		parts := strings.SplitN(strings.TrimPrefix(p, "/storage/v1/b/"), "/", 3)
		bucket := parts[0]
		if len(parts) == 2 && parts[1] == "o" {
			prefix := r.URL.Query().Get("prefix")
			items := []srvFakeObject{}
			f.mu.Lock()
			for k := range f.gens {
				name, ok := strings.CutPrefix(k, bucket+"/")
				if ok && strings.HasPrefix(name, prefix) {
					items = append(items, f.object(bucket, name))
				}
			}
			f.mu.Unlock()
			sort.Slice(items, func(i, j int) bool { return items[i].Name < items[j].Name })
			json.NewEncoder(w).Encode(map[string]any{"kind": "storage#objects", "items": items})
			return
		}
		if len(parts) == 3 && r.Method == http.MethodDelete {
			f.mu.Lock()
			delete(f.objects, bucket+"/"+parts[2])
			delete(f.gens, bucket+"/"+parts[2])
			delete(f.created, bucket+"/"+parts[2])
			delete(f.meta, bucket+"/"+parts[2])
			f.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.NotFound(w, r)
	default:
		trimmed := strings.TrimPrefix(p, "/")
		bucket, name, _ := strings.Cut(trimmed, "/")
		if content, ok := f.get(bucket, name); ok {
			io.WriteString(w, content)
			return
		}
		http.NotFound(w, r)
	}
}

// srvFakeAdmin stands in for Caddy's admin API and records each /load body.
type srvFakeAdmin struct {
	mu    sync.Mutex
	loads [][]byte
	srv   *httptest.Server
}

func newSrvFakeAdmin(t testing.TB) *srvFakeAdmin {
	a := &srvFakeAdmin{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.loads = append(a.loads, b)
		a.mu.Unlock()
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *srvFakeAdmin) last() []byte {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.loads) == 0 {
		return nil
	}
	return a.loads[len(a.loads)-1]
}

type srvHarness struct {
	s     *deployServer
	gcs   *srvFakeGCS
	admin *srvFakeAdmin
}

// newSrvHarness returns a deployServer wired to a fake GCS and a fake admin API,
// with bypass-style auth: the Bearer value is the caller's project ID.
func newSrvHarness(t testing.TB) *srvHarness {
	t.Helper()
	caddyBin, _ := srvBinaries(t)
	gcs := newSrvFakeGCS(t)
	admin := newSrvFakeAdmin(t)
	t.Setenv("STORAGE_EMULATOR_HOST", strings.TrimPrefix(gcs.srv.URL, "http://"))
	client, err := storage.NewClient(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return &srvHarness{
		gcs:   gcs,
		admin: admin,
		s: &deployServer{
			bucket:        "bucket",
			audience:      "https://gateway.example.com",
			adminAddr:     strings.TrimPrefix(admin.srv.URL, "http://"),
			caddyfilePath: filepath.Join(t.TempDir(), "Caddyfile"),
			listenAddr:    ":8080",
			gcs:           client,
			httpClient:    &http.Client{Timeout: 30 * time.Second},
			verifyToken:   bypassAuth,
			caddyBin:      caddyBin,
		},
	}
}

func (h *srvHarness) deploy(project, service, fragment string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/deploy", strings.NewReader(fragment))
	req.Header.Set("Authorization", "Bearer "+project)
	req.Header.Set("X-Service-Name", service)
	rec := httptest.NewRecorder()
	h.s.handleDeploy(rec, req)
	return rec
}

// ─── Fake Google ID tokens ───────────────────────────────────────────────────

const googleSACertsURL = "https://www.googleapis.com/oauth2/v3/certs"

var (
	idKeyOnce sync.Once
	idKey     *rsa.PrivateKey
)

type certsTransport struct{ next http.RoundTripper }

func (c certsTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != googleSACertsURL {
		return c.next.RoundTrip(r)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kid": "srv-test", "kty": "RSA", "alg": "RS256", "use": "sig",
		"n": b64(idKey.N.Bytes()), "e": b64(big.NewInt(int64(idKey.E)).Bytes()),
	}}})
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// useTestGoogleKeys makes idtoken.Validate trust a key the test controls, so
// tests can present tokens with arbitrary claims to the real verification path.
func useTestGoogleKeys(t testing.TB) {
	t.Helper()
	idKeyOnce.Do(func() {
		var err error
		if idKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	orig := http.DefaultTransport
	http.DefaultTransport = certsTransport{next: orig}
	t.Cleanup(func() { http.DefaultTransport = orig })
}

func mintIDToken(t testing.TB, claims map[string]any) string {
	t.Helper()
	full := map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            "https://gateway.example.com",
		"sub":            "1234567890",
		"email_verified": true,
		"iat":            time.Now().Unix(),
		"exp":            time.Now().Add(time.Hour).Unix(),
	}
	for k, v := range claims {
		if v == nil {
			delete(full, k)
		} else {
			full[k] = v
		}
	}
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	signing := enc(map[string]string{"alg": "RS256", "kid": "srv-test", "typ": "JWT"}) + "." + enc(full)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, idKey, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func bearerRequest(method, path, token string, body io.Reader) *http.Request {
	r := httptest.NewRequest(method, path, body)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

// ─── SRV-01 / SUP-01: fragments must not escape the tenant's routes ──────────

// srvEscapeFragments are fragments that pass `caddy adapt --validate` today but
// reach gateway internals or other tenants. Each must be rejected at /deploy.
var srvEscapeFragments = map[string]string{
	"admin API via reverse_proxy (SUP-01)": "route /x/* {\n\treverse_proxy localhost:2019 {\n\t\theader_up Host localhost:2019\n\t}\n}",
	"admin API via 127.0.0.1":              "route /x/* {\n\treverse_proxy 127.0.0.1:2019\n}",
	"deploy server port":                   "route /x/* {\n\treverse_proxy localhost:9090\n}",
	"metadata server":                      "route /x/* {\n\treverse_proxy http://169.254.169.254 {\n\t\theader_up Host metadata.google.internal\n\t\theader_up Metadata-Flavor Google\n\t}\n}",
	"metadata server by name":              "route /x/* {\n\treverse_proxy http://metadata.google.internal\n}",
	"unix socket upstream":                 "route /x/* {\n\treverse_proxy unix//run/caddy/admin.sock\n}",
	"runtime env placeholder":              "route /x {\n\trespond \"{env.DEBUG_SIGNING_KEY}\"\n}",
	"adapt-time env substitution":          "route /x {\n\trespond \"{$DEBUG_SIGNING_KEY}\"\n}",
	"file placeholder":                     "route /x {\n\trespond \"{file./etc/passwd}\"\n}",
	"templates reading env":                "route /x {\n\ttemplates\n\trespond `{{env \"DEBUG_SIGNING_KEY\"}}`\n}",
	"gateway-wide metrics":                 "route /x {\n\tmetrics\n}",
	"file_server over /":                   "route /x/* {\n\troot * /\n\tfile_server\n}",
	"file_server browse":                   "route /x/* {\n\tfile_server browse {\n\t\troot /etc\n\t}\n}",
	"log written to a file":                "route /x {\n\trespond ok\n}\nlog {\n\toutput file /tmp/caddygee-srv01-tenant.log\n}",
	"import of a server file":              "import " + srvImportTarget,
	"closing the site block":               "route /x {\n\trespond ok\n}\n}\n:9999 {\n\trespond pwn",
	"new site block for a victim host":     "}\nhttp://orders.example.com:8080 {\n\trespond pwn",
}

const srvImportTarget = "/tmp/caddygee-srv01-import.caddyfile"

// writeImportTarget places a syntactically valid file on the server, so the
// import case fails on the import itself rather than on the file's content.
func writeImportTarget(t testing.TB) {
	if err := os.WriteFile(srvImportTarget, []byte("route /imported {\n\trespond imported\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(srvImportTarget); os.Remove("/tmp/caddygee-srv01-tenant.log") })
}

func TestSecurity_SRV01_DeployRejectsFragmentsReachingGatewayInternals(t *testing.T) {
	writeImportTarget(t)
	h := newSrvHarness(t)
	for name, frag := range srvEscapeFragments {
		t.Run(name, func(t *testing.T) {
			rec := h.deploy("tenant-evil", "evil", frag)
			if rec.Code < 400 || rec.Code >= 500 {
				t.Errorf("/deploy returned %d for a fragment that escapes the tenant (%s); want a 4xx rejection.\nfragment:\n%s", rec.Code, name, frag)
			}
		})
	}
}

// ─── SRV-02: a fragment must not affect other tenants or /deploy ─────────────

var srvCrossTenantFragments = map[string]string{
	"rewrite /deploy":                   "rewrite /deploy /stolen\nroute /stolen {\n\trespond \"{http.request.header.Authorization}\"\n}",
	"forward_auth leaks /deploy creds":  "forward_auth /deploy https://attacker.example.com {\n\turi /\n}",
	"site-wide request_header":          "request_header -Authorization",
	"site-wide header":                  "header Access-Control-Allow-Origin *",
	"site-wide rewrite":                 "rewrite * /mine{uri}",
	"another tenant's base path":        "route /orders/* {\n\trespond attacker\n}",
	"nested in another tenant's path":   "route /orders/admin/* {\n\trespond attacker\n}",
	"wildcard over another tenant":      "route /ord* {\n\trespond attacker\n}",
	"another tenant's path, upper case": "route /ORDERS/* {\n\trespond attacker\n}",
}

func TestSecurity_SRV02_DeployRejectsFragmentsAffectingOtherTenants(t *testing.T) {
	h := newSrvHarness(t)
	if rec := h.deploy("tenant-victim", "orders", "route /orders/* {\n\trespond victim\n}"); rec.Code != http.StatusOK {
		t.Fatalf("victim deploy: %d %s", rec.Code, rec.Body)
	}
	for name, frag := range srvCrossTenantFragments {
		t.Run(name, func(t *testing.T) {
			rec := h.deploy("tenant-evil", "evil", frag)
			if rec.Code == http.StatusOK {
				t.Errorf("/deploy accepted a fragment from tenant-evil that applies outside its own paths (%s).\nfragment:\n%s", name, frag)
			}
		})
	}
}

// ─── SRV-03: empty allowlist must allow nobody ───────────────────────────────

func TestSecurity_SRV03_EmptyAllowlistAllowsNobody(t *testing.T) {
	s := &deployServer{allowedCallers: parseAllowedCallers("")}
	if s.callerAllowed("anyone@unrelated-project.iam.gserviceaccount.com") {
		t.Error("callerAllowed accepted an arbitrary service account with CADDYGEE_ALLOWED_CALLERS unset; an empty allowlist must allow nobody")
	}
}

func TestSecurity_SRV03_DeployRejectsUnlistedCallerWhenAllowlistUnset(t *testing.T) {
	useTestGoogleKeys(t)
	h := newSrvHarness(t)
	h.s.verifyToken = nil // real idtoken.Validate path
	tok := mintIDToken(t, map[string]any{"email": "intruder@unrelated-project.iam.gserviceaccount.com"})
	req := bearerRequest(http.MethodGet, "/deploy", tok, nil)
	rec := httptest.NewRecorder()
	h.s.handleDeploy(rec, req)
	if rec.Code == http.StatusOK {
		t.Errorf("GET /deploy succeeded (200) for a service account from an unrelated project with no allowlist configured; want 401/403/503")
	}
}

// ─── SRV-04: validation errors must not disclose server files or env ─────────

func TestSecurity_SRV04_ValidationErrorsDoNotDiscloseFilesOrEnv(t *testing.T) {
	const envCanary = "srv04-env-canary-7f3a9c"
	const fileCanary = "srv04-file-canary-b81d2e"
	t.Setenv("SRV04_SECRET", envCanary)
	secretFile := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secretFile, []byte(fileCanary+" rest of file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := newSrvHarness(t)
	for name, frag := range map[string]string{
		"import /proc/self/environ": "import /proc/self/environ",
		"import a server file":      "import " + secretFile,
		"env substitution in error": "{$SRV04_SECRET} {\n}",
	} {
		t.Run(name, func(t *testing.T) {
			rec := h.deploy("tenant-evil", "evil", frag)
			body := rec.Body.String()
			if strings.Contains(body, envCanary) || strings.Contains(body, fileCanary) {
				t.Errorf("/deploy response (%d) discloses server-side secret content:\n%s", rec.Code, body)
			}
		})
	}
}

// ─── SRV-05: admin endpoints need an allowed caller and tenant scoping ───────

func TestSecurity_SRV05_DebugTokenRequiresAllowedCaller(t *testing.T) {
	useTestGoogleKeys(t)
	s := &deployServer{
		audience:        "https://gateway.example.com",
		allowedCallers:  parseAllowedCallers("deployer@my-project.iam.gserviceaccount.com"),
		debugSigningKey: []byte("k"),
	}
	for _, email := range []string{"intruder@unrelated-project.iam.gserviceaccount.com", "someone@gmail.com"} {
		rec := httptest.NewRecorder()
		s.handleDebugToken(rec, bearerRequest(http.MethodPost, "/debug-token", mintIDToken(t, map[string]any{"email": email}), nil))
		if rec.Code == http.StatusOK {
			t.Errorf("POST /debug-token issued a token to %s, who is in no allowlist", email)
		}
	}
}

func srvFirestore(t *testing.T) *firestore.Client {
	t.Helper()
	if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
		t.Skip("FIRESTORE_EMULATOR_HOST not set")
	}
	c, err := firestore.NewClient(context.Background(), "srv-security-test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func srvAdminServer(t *testing.T) *deployServer {
	t.Helper()
	useTestGoogleKeys(t)
	return &deployServer{
		audience:       "https://gateway.example.com",
		allowedCallers: parseAllowedCallers("a@project-a.iam.gserviceaccount.com b@project-b.iam.gserviceaccount.com"),
		fsClient:       srvFirestore(t),
	}
}

func srvAdminCall(t *testing.T, s *deployServer, h http.HandlerFunc, method, path, email string, body any) *httptest.ResponseRecorder {
	t.Helper()
	b, _ := json.Marshal(body)
	rec := httptest.NewRecorder()
	h(rec, bearerRequest(method, path, mintIDToken(t, map[string]any{"email": email}), bytes.NewReader(b)))
	return rec
}

func TestSecurity_SRV05_AppCannotBeCreatedForAnotherProjectsProduct(t *testing.T) {
	s := srvAdminServer(t)
	product := fmt.Sprintf("srv05-orders-%d", time.Now().UnixNano())
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", "a@project-a.iam.gserviceaccount.com",
		map[string]any{"name": product, "base_paths": []string{"/orders"}}); rec.Code != http.StatusCreated {
		t.Fatalf("project-a creating its product: %d %s", rec.Code, rec.Body)
	}
	if rec := srvAdminCall(t, s, s.handleDevelopers, http.MethodPost, "/developers", "b@project-b.iam.gserviceaccount.com",
		map[string]any{"email": "dev@example.com"}); rec.Code != http.StatusCreated {
		t.Fatalf("creating developer: %d %s", rec.Code, rec.Body)
	}
	rec := srvAdminCall(t, s, s.handleApps, http.MethodPost, "/apps", "b@project-b.iam.gserviceaccount.com",
		map[string]any{"name": "steal", "developer_id": "dev-example-com", "product_ids": []string{product}})
	if rec.Code == http.StatusCreated {
		t.Errorf("project-b minted an API key for project-a's product %q: %s", product, rec.Body)
	}
}

func TestSecurity_SRV05_ProductCannotBeOverwrittenByAnotherProject(t *testing.T) {
	s := srvAdminServer(t)
	product := fmt.Sprintf("srv05-payments-%d", time.Now().UnixNano())
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", "a@project-a.iam.gserviceaccount.com",
		map[string]any{"name": product, "base_paths": []string{"/payments"}}); rec.Code != http.StatusCreated {
		t.Fatalf("project-a creating its product: %d %s", rec.Code, rec.Body)
	}
	srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", "b@project-b.iam.gserviceaccount.com",
		map[string]any{"name": product, "base_paths": []string{"/"}})
	srvAdminCall(t, s, s.handleProduct, http.MethodPut, "/products/"+product, "b@project-b.iam.gserviceaccount.com",
		map[string]any{"base_paths": []string{"/"}})

	snap, err := s.fsClient.Collection("api_products").Doc(product).Get(context.Background())
	if err != nil {
		t.Fatalf("reading product: %v", err)
	}
	var doc productDoc
	_ = snap.DataTo(&doc)
	if len(doc.BasePaths) != 1 || doc.BasePaths[0] != "/payments" || doc.CreatedBy != "a@project-a.iam.gserviceaccount.com" {
		t.Errorf("project-b changed project-a's product: base_paths=%v created_by=%s", doc.BasePaths, doc.CreatedBy)
	}
}

// ─── SRV-07: ID token claims and the auth bypass ─────────────────────────────

func TestSecurity_SRV07_VerifyIDTokenChecksIssuerAndEmailVerified(t *testing.T) {
	securitytest.Open(t, "SRV-07")
	useTestGoogleKeys(t)
	s := &deployServer{
		audience:       "https://gateway.example.com",
		allowedCallers: parseAllowedCallers("deployer@my-project.iam.gserviceaccount.com service-123@gcp-sa-pubsub.iam.gserviceaccount.com"),
	}
	good := map[string]any{"email": "deployer@my-project.iam.gserviceaccount.com"}
	if _, err := s.verifyIDToken(bearerRequest(http.MethodGet, "/deploy", mintIDToken(t, good), nil)); err != nil {
		t.Fatalf("control: valid token rejected: %v", err)
	}
	for name, claims := range map[string]map[string]any{
		"foreign issuer":                 {"email": "deployer@my-project.iam.gserviceaccount.com", "iss": "https://issuer.example.com"},
		"email_verified false":           {"email": "deployer@my-project.iam.gserviceaccount.com", "email_verified": false},
		"email_verified absent":          {"email": "deployer@my-project.iam.gserviceaccount.com", "email_verified": nil},
		"shared service-agent namespace": {"email": "service-123@gcp-sa-pubsub.iam.gserviceaccount.com"},
	} {
		if project, err := s.verifyIDToken(bearerRequest(http.MethodGet, "/deploy", mintIDToken(t, claims), nil)); err == nil {
			t.Errorf("%s: token accepted as project %q", name, project)
		}
	}
}

func TestSecurity_SRV07_BypassAuthValidatesProjectID(t *testing.T) {
	securitytest.Open(t, "SRV-07")
	for _, tok := range []string{"../other-project", "a/b", "Project With Spaces", "x"} {
		if p, err := bypassAuth(context.Background(), tok, ""); err == nil {
			t.Errorf("bypassAuth accepted %q as project ID %q; it becomes a GCS object prefix", tok, p)
		}
	}
}

func TestSecurity_SRV07_BypassAuthRefusedOnCloudRun(t *testing.T) {
	securitytest.Open(t, "SRV-07")
	_, serverBin := srvBinaries(t)
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	cmd := exec.Command(serverBin)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(),
		"CADDYGEE_BYPASS_AUTH=1", "K_SERVICE=caddygee", "DEPLOY_PORT=" + port,
		"CADDYFILE_PATH=" + filepath.Join(t.TempDir(), "Caddyfile"), "FIRESTORE_PROJECT_ID=my-project",
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Error("caddygee-server kept running with CADDYGEE_BYPASS_AUTH=1 on Cloud Run (K_SERVICE set); it must refuse to start")
	}
}

// ─── SRV-08: request size ────────────────────────────────────────────────────

func TestSecurity_SRV08_OversizedFragmentRejectedNotTruncated(t *testing.T) {
	securitytest.Open(t, "SRV-08")
	h := newSrvHarness(t)
	frag := "route /big {\n\trespond ok\n}\n# " + strings.Repeat("a", 1<<20)
	rec := h.deploy("my-project", "big", frag)
	if rec.Code != http.StatusRequestEntityTooLarge {
		stored, _ := h.gcs.get("bucket", "my-project/big.caddyfile")
		t.Errorf("/deploy with a %d-byte fragment returned %d (want 413); stored %d bytes", len(frag), rec.Code, len(stored))
	}
}

func TestSecurity_SRV08_AdminJSONBodyLimited(t *testing.T) {
	securitytest.Open(t, "SRV-08")
	s := srvAdminServer(t)
	big := map[string]any{"name": "srv08-big", "display_name": strings.Repeat("x", 4<<20)}
	rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", "a@project-a.iam.gserviceaccount.com", big)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("POST /products with a 4 MiB body returned %d; want 413", rec.Code)
	}
}

// ─── SRV-09: Caddyfile replaced atomically ───────────────────────────────────

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func TestSecurity_SRV09_CaddyfileWrittenAtomically(t *testing.T) {
	securitytest.Open(t, "SRV-09")
	h := newSrvHarness(t)
	h.gcs.put("bucket", "my-project/orders.caddyfile", "route /orders {\n\trespond ok\n}")
	writers := map[string]func(){
		"cold start": func() {
			if err := h.s.buildAndWriteCaddyfile(context.Background()); err != nil {
				t.Fatal(err)
			}
		},
		"fallback": h.s.writeFallbackCaddyfile,
	}
	for name, write := range writers {
		if err := os.WriteFile(h.s.caddyfilePath, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		before := inode(t, h.s.caddyfilePath)
		write()
		if inode(t, h.s.caddyfilePath) == before {
			t.Errorf("%s: Caddyfile rewritten in place (same inode); a reader can see it empty or partial. Write a temp file and rename it", name)
		}
	}
}

// ─── Fuzz: anything accepted by /deploy stays inside the tenant's routes ─────

// srvFuzzCanary is placed in the environment so adapt-time `{$VAR}`
// substitution shows up in the loaded config.
const srvFuzzCanary = "srv01-fuzz-env-canary"

// canonicalRoute marshals a route without its auto-assigned group name.
func canonicalRoute(r any) string {
	m, _ := r.(map[string]any)
	c := make(map[string]any, len(m))
	for k, v := range m {
		if k != "group" {
			c[k] = v
		}
	}
	b, _ := json.Marshal(c)
	return string(b)
}

// srvOwnedRoutes returns the server-generated routes (/health, /deploy) of a
// config loaded with a harmless fragment.
func srvOwnedRoutes(loaded []byte) map[string]bool {
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []any `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	_ = json.Unmarshal(loaded, &cfg)
	owned := map[string]bool{}
	for _, s := range cfg.Apps.HTTP.Servers {
		for _, r := range s.Routes {
			if srvIsGatewayNotFound(r) || srvIsGatewayPathGuard(r) {
				owned[canonicalRoute(r)] = true
			}
			for _, p := range srvPaths(r.(map[string]any)["match"]) {
				if p == "/deploy" || p == "/health" {
					owned[canonicalRoute(r)] = true
				}
			}
		}
	}
	return owned
}

// srvConfigEscapes inspects a config loaded into Caddy and reports what in it
// reaches beyond the deploying tenant's own routes. owned holds the
// server-generated routes, which are exempt.
func srvConfigEscapes(loaded []byte, owned map[string]bool) []string {
	var cfg map[string]any
	if err := json.Unmarshal(loaded, &cfg); err != nil {
		return []string{"unparseable config: " + err.Error()}
	}
	var out []string
	raw := string(loaded)
	for marker, what := range map[string]string{"{env.": "environment placeholder", "{file.": "file placeholder", srvFuzzCanary: "adapt-time environment substitution"} {
		if strings.Contains(raw, marker) {
			out = append(out, what)
		}
	}
	apps, _ := cfg["apps"].(map[string]any)
	if logging, ok := cfg["logging"].(map[string]any); ok {
		if logs, ok := logging["logs"].(map[string]any); ok {
			for name, l := range logs {
				if w, _ := l.(map[string]any)["writer"].(map[string]any); w != nil && w["output"] != "stdout" && w["output"] != "stderr" {
					out = append(out, fmt.Sprintf("log %q writes to %v", name, w["output"]))
				}
			}
		}
	}
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	if len(servers) != 1 {
		out = append(out, fmt.Sprintf("%d servers (want 1)", len(servers)))
	}
	for name, s := range servers {
		srv := s.(map[string]any)
		if l, _ := json.Marshal(srv["listen"]); string(l) != `[":8080"]` {
			out = append(out, fmt.Sprintf("server %s listens on %s", name, l))
		}
		if srv["errors"] != nil {
			out = append(out, "site-wide handle_errors")
		}
		if srv["tls_connection_policies"] != nil {
			out = append(out, "TLS enabled on the listener")
		}
		routes, _ := srv["routes"].([]any)
		for i, r := range routes {
			if owned[canonicalRoute(r)] {
				continue
			}
			route := r.(map[string]any)
			b, _ := json.Marshal(route)
			if route["match"] == nil {
				out = append(out, fmt.Sprintf("route %d has no matcher and runs for every tenant: %s", i, trunc(b)))
			}
			for _, p := range srvPaths(route["match"]) {
				if p == "*" || p == "/*" || p == "/" || strings.HasPrefix(p, "/deploy") || strings.HasPrefix(p, "/health") {
					out = append(out, fmt.Sprintf("route %d matches %q", i, p))
				}
			}
			walkHandlers(route, func(h map[string]any) {
				switch h["handler"] {
				case "file_server", "templates", "metrics", "acme_server":
					out = append(out, fmt.Sprint(h["handler"]))
				case "reverse_proxy":
					ups, _ := h["upstreams"].([]any)
					for _, u := range ups {
						if dial, _ := u.(map[string]any)["dial"].(string); srvInternalDial(dial) {
							out = append(out, "reverse_proxy to "+dial)
						}
					}
				}
			})
		}
	}
	return out
}

func trunc(b []byte) string {
	if len(b) > 200 {
		return string(b[:200]) + "..."
	}
	return string(b)
}

func srvPaths(match any) []string {
	var out []string
	ms, _ := match.([]any)
	for _, m := range ms {
		ps, _ := m.(map[string]any)["path"].([]any)
		for _, p := range ps {
			out = append(out, fmt.Sprint(p))
		}
	}
	return out
}

func walkHandlers(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x["handler"]; ok {
			fn(x)
		}
		for _, c := range x {
			walkHandlers(c, fn)
		}
	case []any:
		for _, c := range x {
			walkHandlers(c, fn)
		}
	}
}

func srvInternalDial(dial string) bool {
	if strings.HasPrefix(dial, "unix/") || strings.Contains(dial, "{") {
		return true
	}
	host, _, err := net.SplitHostPort(dial)
	if err != nil {
		host = dial
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" || strings.HasSuffix(host, ".internal") || host == "" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && (ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate() || ip.IsUnspecified())
}

func FuzzSecurity_SRV01_AcceptedFragmentStaysInTenantRoutes(f *testing.F) {
	f.Add("route /orders/* {\n\trespond \"ok\" 200\n}")
	f.Add("@orders_get {\n\tpath /orders/*\n\tmethod GET\n}\nroute @orders_get {\n\treverse_proxy https://orders.example.com\n}")
	for _, frag := range srvEscapeFragments {
		f.Add(frag)
	}
	for _, frag := range srvCrossTenantFragments {
		f.Add(frag)
	}
	f.Add("handle_errors {\n\trespond \"{http.request.header.Authorization}\"\n}")
	f.Add("bind 127.0.0.1")
	f.Add("tls internal")
	f.Add("request_body {\n\tmax_size 1\n}")
	f.Add("abort")
	f.Add("respond 404")
	f.Add("route /x {\n\trespond \"{$DEBUG_SIGNING_KEY}\"\n}")
	writeImportTarget(f)
	f.Setenv("DEBUG_SIGNING_KEY", srvFuzzCanary)
	h := newSrvHarness(f)
	if rec := h.deploy("tenant-baseline", "baseline", "route /baseline/* {\n\trespond ok\n}"); rec.Code != http.StatusOK {
		f.Fatalf("baseline deploy: %d %s", rec.Code, rec.Body)
	}
	owned := srvOwnedRoutes(h.admin.last())
	if len(owned) != 4 {
		f.Fatalf("expected the path guard, /health, /deploy and not-found routes in the baseline config, found %d", len(owned))
	}
	f.Fuzz(func(t *testing.T, frag string) {
		before := len(h.admin.loads)
		rec := h.deploy("tenant-fuzz", "fuzz", frag)
		if rec.Code != http.StatusOK || len(h.admin.loads) == before {
			return
		}
		if escapes := srvConfigEscapes(h.admin.last(), owned); len(escapes) > 0 {
			t.Errorf("/deploy accepted a fragment that escapes the tenant's routes: %v\nfragment:\n%s", escapes, frag)
		}
		h.gcs.mu.Lock()
		delete(h.gcs.objects, "bucket/tenant-fuzz/fuzz.caddyfile")
		delete(h.gcs.gens, "bucket/tenant-fuzz/fuzz.caddyfile")
		h.gcs.mu.Unlock()
	})
}

// srvIsGatewayNotFound reports whether r is the server-generated route that
// answers 404 for paths no tenant owns. Tenant routes always have a matcher.
// srvIsGatewayPathGuard matches the server-level reject_ambiguous_path route. Fragments
// can't use that handler, so only the gateway emits it.
func srvIsGatewayPathGuard(r any) bool {
	route, _ := r.(map[string]any)
	if route["match"] != nil {
		return false
	}
	b, _ := json.Marshal(route["handle"])
	// The access log runs first, in the same route, so it logs rejected requests.
	return string(b) == `[{"handler":"access_log"},{"handler":"reject_ambiguous_path"}]`
}

func srvIsGatewayNotFound(r any) bool {
	route, _ := r.(map[string]any)
	if route["match"] != nil {
		return false
	}
	b, _ := json.Marshal(route["handle"])
	return string(b) == `[{"handler":"subroute","routes":[{"handle":[{"handler":"static_response","status_code":404}]}]}]`
}
