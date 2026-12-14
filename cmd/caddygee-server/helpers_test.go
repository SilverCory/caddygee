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
	"errors"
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
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
)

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

func (a *srvFakeAdmin) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.loads)
}

// srv2NoDNS makes every hostname lookup in this process fail at once, so tests
// never reach the network and hostnames take the policy's lookup-error path.
func srv2NoDNS(t testing.TB) {
	t.Helper()
	orig := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("srv2: DNS disabled in this test")
	}}
	t.Cleanup(func() { net.DefaultResolver = orig })
}

// srv2BlackholeDNS makes every hostname lookup wait for a DNS server that
// never answers, as a tenant's own unresponsive name server would.
func srv2BlackholeDNS(t testing.TB) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	orig := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = orig })
}

func srv2MustDeploy(t testing.TB, h *srvHarness, project, service, frag string) {
	t.Helper()
	if rec := h.deploy(project, service, frag); rec.Code != http.StatusOK {
		t.Fatalf("setup deploy %s/%s: %d %s", project, service, rec.Code, rec.Body)
	}
}

func srv2ExpectRejected(t *testing.T, h *srvHarness, project string, cases map[string]string, why string) {
	t.Helper()
	i := 0
	for name, frag := range cases {
		i++
		svc := fmt.Sprintf("probe%d", i)
		t.Run(name, func(t *testing.T) {
			if rec := h.deploy(project, svc, frag); rec.Code == http.StatusOK {
				t.Errorf("/deploy accepted a fragment that %s (%s).\nfragment:\n%s", why, name, frag)
			}
		})
	}
}

// srv2WrapCaddy writes a shell wrapper around the real caddy binary.
func srv2WrapCaddy(t *testing.T, body string) string {
	t.Helper()
	real, _ := srvBinaries(t)
	p := filepath.Join(t.TempDir(), "caddy-wrap")
	script := "#!/bin/sh\nREAL=" + real + "\n" + body
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}
