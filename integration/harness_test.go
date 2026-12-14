//go:build integration

package integration_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// binaries built once per test run.
var (
	caddyBin       string
	caddygeeSrvBin string
	caddygeeCLIBin string
	moduleRoot     string
	onceBuild      sync.Once
	buildErr       error
)

func buildBinaries(t *testing.T) {
	t.Helper()
	onceBuild.Do(func() {
		// Locate module root from the integration package directory.
		out, err := exec.Command("go", "env", "GOMOD").Output()
		if err != nil {
			buildErr = fmt.Errorf("finding module root: %w", err)
			return
		}
		moduleRoot = filepath.Dir(strings.TrimSpace(string(out)))

		tmp, err := os.MkdirTemp("", "caddygee-bins-*")
		if err != nil {
			buildErr = err
			return
		}
		t.Logf("building binaries into %s (module root: %s)", tmp, moduleRoot)

		caddyBin = filepath.Join(tmp, "caddy")
		buildCmd := exec.Command("go", "build", "-o", caddyBin, "./cmd/caddy")
		buildCmd.Dir = moduleRoot
		buildOut, err := buildCmd.CombinedOutput()
		if err != nil {
			buildErr = fmt.Errorf("building caddy: %w\n%s", err, buildOut)
			return
		}

		caddygeeSrvBin = filepath.Join(tmp, "caddygee-server")
		buildCmd = exec.Command("go", "build", "-o", caddygeeSrvBin, "./cmd/caddygee-server")
		buildCmd.Dir = moduleRoot
		buildOut, err = buildCmd.CombinedOutput()
		if err != nil {
			buildErr = fmt.Errorf("building caddygee-server: %w\n%s", err, buildOut)
			return
		}
		caddygeeCLIBin = filepath.Join(tmp, "caddygee-cli")
		buildCmd = exec.Command("go", "build", "-o", caddygeeCLIBin, "./cmd/caddygee")
		buildCmd.Dir = moduleRoot
		buildOut, err = buildCmd.CombinedOutput()
		if err != nil {
			buildErr = fmt.Errorf("building caddygee-cli: %w\n%s", err, buildOut)
			return
		}
		t.Logf("binaries built")
	})
	if buildErr != nil {
		t.Fatalf("build failed: %v", buildErr)
	}
}

// fakeGCS is an in-process fake Google Cloud Storage JSON API v1 server.
// It supports the minimal surface used by the GCS storage client:
//   - GET /storage/v1/b/{bucket}           — bucket exists
//   - GET /storage/v1/b/{bucket}/o         — list objects
//   - GET /storage/v1/b/{bucket}/o/{name}  — get object metadata
//   - GET /storage/v1/b/{bucket}/o/{name}?alt=media — download
//   - POST /upload/storage/v1/b/{bucket}/o?uploadType=multipart — upload
//   - DELETE /storage/v1/b/{bucket}/o/{name} — delete
//
// Every write is a new generation with a new timeCreated and the custom
// metadata sent with it, as in real GCS. The config sync loop relies on
// generations to notice changes, and path ownership on the metadata.
type fakeGCS struct {
	mu      sync.RWMutex
	objects map[string][]byte // key: "bucket/name"
	gens    map[string]int64  // key: "bucket/name"
	created map[string]time.Time
	meta    map[string]map[string]string
	nextGen int64
	srv     *httptest.Server
	t       *testing.T
}

func newFakeGCS(t *testing.T) *fakeGCS {
	f := &fakeGCS{objects: make(map[string][]byte), gens: make(map[string]int64), created: make(map[string]time.Time), meta: make(map[string]map[string]string), t: t}
	mux := http.NewServeMux()
	mux.HandleFunc("/", f.handle)
	f.srv = httptest.NewServer(mux)
	return f
}

func (f *fakeGCS) URL() string { return f.srv.URL }

func (f *fakeGCS) Close() { f.srv.Close() }

// Put stores an object directly (used to pre-seed the bucket).
func (f *fakeGCS) Put(bucket, name, content string) {
	f.mu.Lock()
	f.store(bucket+"/"+name, []byte(content), nil)
	f.mu.Unlock()
}

// PutCreated stores an object with the given creation time.
func (f *fakeGCS) PutCreated(bucket, name, content string, created time.Time) {
	f.mu.Lock()
	f.store(bucket+"/"+name, []byte(content), nil)
	f.created[bucket+"/"+name] = created
	f.mu.Unlock()
}

// Delete removes an object directly (simulates another instance deleting it).
func (f *fakeGCS) Delete(bucket, name string) {
	f.mu.Lock()
	f.remove(bucket + "/" + name)
	f.mu.Unlock()
}

// store writes an object and assigns it a new generation. Caller holds f.mu.
func (f *fakeGCS) store(key string, content []byte, meta map[string]string) int64 {
	f.nextGen++
	f.objects[key] = content
	f.gens[key] = f.nextGen
	f.created[key] = time.Now()
	f.meta[key] = meta
	return f.nextGen
}

// remove deletes an object. Caller holds f.mu.
func (f *fakeGCS) remove(key string) {
	delete(f.objects, key)
	delete(f.gens, key)
	delete(f.created, key)
	delete(f.meta, key)
}

// object describes an object. Caller holds f.mu.
func (f *fakeGCS) object(bucket, name string) gcsObject {
	key := bucket + "/" + name
	return gcsObject{
		Kind:        "storage#object",
		Name:        name,
		Bucket:      bucket,
		Size:        fmt.Sprint(len(f.objects[key])),
		Generation:  fmt.Sprint(f.gens[key]),
		TimeCreated: f.created[key].UTC().Format(time.RFC3339Nano),
		Metadata:    f.meta[key],
	}
}

// Get retrieves an object directly (used for assertions).
func (f *fakeGCS) Get(bucket, name string) (string, bool) {
	f.mu.RLock()
	b, ok := f.objects[bucket+"/"+name]
	f.mu.RUnlock()
	return string(b), ok
}

func (f *fakeGCS) handle(w http.ResponseWriter, r *http.Request) {
	if f.t != nil {
		f.t.Logf("fakeGCS: %s %s %s", r.Method, r.URL.Path, r.URL.RawQuery)
	}
	path := r.URL.Path

	// Upload: POST /upload/storage/v1/b/{bucket}/o
	if strings.HasPrefix(path, "/upload/storage/v1/b/") && r.Method == http.MethodPost {
		f.handleUpload(w, r, strings.TrimPrefix(path, "/upload/storage/v1/b/"))
		return
	}

	// Storage API: /storage/v1/b/{bucket}[/o[/{name}]]
	rest := strings.TrimPrefix(path, "/storage/v1/b/")
	if rest != path {
		// JSON API path handled below.
	} else {
		// XML-API / emulator direct path: /{bucket}/{object...}
		// Used by the GCS client when STORAGE_EMULATOR_HOST is set for downloads.
		trimmed := strings.TrimPrefix(path, "/")
		slash := strings.IndexByte(trimmed, '/')
		if slash >= 0 && r.Method == http.MethodGet {
			bucket := trimmed[:slash]
			name := trimmed[slash+1:]
			f.handleDownload(w, r, bucket, name)
			return
		}
		http.NotFound(w, r)
		return
	}

	parts := strings.SplitN(rest, "/", 3)
	bucket := parts[0]

	switch {
	case len(parts) == 1:
		// GET /storage/v1/b/{bucket} — bucket metadata
		f.handleBucket(w, r, bucket)
	case len(parts) == 2 && parts[1] == "o":
		// GET /storage/v1/b/{bucket}/o — list objects
		f.handleList(w, r, bucket)
	case len(parts) == 3 && parts[1] == "o":
		name := parts[2]
		// URL-decode any %2F in name
		if decoded, err := decodePathSegment(name); err == nil {
			name = decoded
		}
		if r.Method == http.MethodDelete {
			f.handleDelete(w, r, bucket, name)
		} else if r.URL.Query().Get("alt") == "media" {
			f.handleDownload(w, r, bucket, name)
		} else {
			f.handleMetadata(w, r, bucket, name)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeGCS) handleBucket(w http.ResponseWriter, _ *http.Request, bucket string) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprintf(w, `{"kind":"storage#bucket","name":%q}`, bucket)
}

type gcsObject struct {
	Kind        string            `json:"kind"`
	Name        string            `json:"name"`
	Bucket      string            `json:"bucket"`
	Size        string            `json:"size"`
	Generation  string            `json:"generation,omitempty"`
	TimeCreated string            `json:"timeCreated,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
}

type gcsListResponse struct {
	Kind  string      `json:"kind"`
	Items []gcsObject `json:"items"`
}

func (f *fakeGCS) handleList(w http.ResponseWriter, r *http.Request, bucket string) {
	prefix := r.URL.Query().Get("prefix")
	f.mu.RLock()
	var items []gcsObject
	for key := range f.objects {
		pfx := bucket + "/"
		if !strings.HasPrefix(key, pfx) {
			continue
		}
		name := strings.TrimPrefix(key, pfx)
		if prefix != "" && !strings.HasPrefix(name, prefix) {
			continue
		}
		items = append(items, f.object(bucket, name))
	}
	f.mu.RUnlock()
	resp := gcsListResponse{Kind: "storage#objects", Items: items}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(resp)
}

func (f *fakeGCS) handleMetadata(w http.ResponseWriter, _ *http.Request, bucket, name string) {
	f.mu.RLock()
	_, ok := f.objects[bucket+"/"+name]
	obj := f.object(bucket, name)
	f.mu.RUnlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(obj)
}

func (f *fakeGCS) handleDownload(w http.ResponseWriter, _ *http.Request, bucket, name string) {
	f.mu.RLock()
	val, ok := f.objects[bucket+"/"+name]
	f.mu.RUnlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write(val)
}

func (f *fakeGCS) handleUpload(w http.ResponseWriter, r *http.Request, rest string) {
	// rest = "{bucket}/o"
	bucket := strings.TrimSuffix(rest, "/o")
	name := r.URL.Query().Get("name")

	uploadType := r.URL.Query().Get("uploadType")
	var content []byte
	var custom map[string]string

	switch uploadType {
	case "multipart":
		ct := r.Header.Get("Content-Type")
		_, params, err := mime.ParseMediaType(ct)
		if err != nil {
			http.Error(w, "bad content-type: "+err.Error(), http.StatusBadRequest)
			return
		}
		mr := multipart.NewReader(r.Body, params["boundary"])
		// First part: JSON metadata
		metaPart, err := mr.NextPart()
		if err != nil {
			http.Error(w, "reading metadata part: "+err.Error(), http.StatusBadRequest)
			return
		}
		var meta struct {
			Name     string            `json:"name"`
			Metadata map[string]string `json:"metadata"`
		}
		if err := json.NewDecoder(metaPart).Decode(&meta); err != nil {
			http.Error(w, "decoding metadata: "+err.Error(), http.StatusBadRequest)
			return
		}
		if name == "" {
			name = meta.Name
		}
		custom = meta.Metadata
		// Second part: object body
		dataPart, err := mr.NextPart()
		if err != nil {
			http.Error(w, "reading data part: "+err.Error(), http.StatusBadRequest)
			return
		}
		content, err = io.ReadAll(dataPart)
		if err != nil {
			http.Error(w, "reading data: "+err.Error(), http.StatusInternalServerError)
			return
		}
	case "media":
		var err error
		content, err = io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "reading body: "+err.Error(), http.StatusInternalServerError)
			return
		}
	default:
		// resumable or unknown — try reading body directly
		var err error
		content, err = io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "reading body: "+err.Error(), http.StatusInternalServerError)
			return
		}
	}

	if name == "" {
		http.Error(w, "object name required", http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	if !f.generationMatches(r, bucket+"/"+name) {
		f.mu.Unlock()
		http.Error(w, "precondition failed", http.StatusPreconditionFailed)
		return
	}
	f.store(bucket+"/"+name, content, custom)
	obj := f.object(bucket, name)
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(obj)
}

func decodePathSegment(s string) (string, error) {
	var buf strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '%' && i+2 < len(s) {
			var b byte
			_, err := fmt.Sscanf(s[i+1:i+3], "%02X", &b)
			if err != nil {
				return "", err
			}
			buf.WriteByte(b)
			i += 3
		} else {
			buf.WriteByte(s[i])
			i++
		}
	}
	return buf.String(), nil
}

// gatewayHandle manages a running caddygee-server and caddy pair.
type gatewayHandle struct {
	t          *testing.T
	srvCmd     *exec.Cmd
	caddyCmd   *exec.Cmd
	deployPort string
	caddyPort  string
	adminPort  string
	bucket     string
	workDir    string
	gcs        *fakeGCS
	projectID  string
	caddyLog   *testLog // caddy subprocess log (may be watched for debug lines)
}

// startGateway builds and starts caddygee-server + caddy for one test.
// envName sets ENVIRONMENT_NAME in the subprocess.
func startGateway(t *testing.T, envName string) *gatewayHandle {
	return startGatewayWithOpts(t, envName, nil)
}

// startGatewayWithOpts is like startGateway but accepts additional env vars
// appended to the subprocess environment (e.g. DEBUG_SIGNING_KEY).
func startGatewayWithOpts(t *testing.T, envName string, extraEnv []string) *gatewayHandle {
	t.Helper()
	buildBinaries(t)

	gcs := newFakeGCS(t)
	t.Cleanup(gcs.Close)

	workDir := t.TempDir()
	caddyfilePath := filepath.Join(workDir, "Caddyfile")
	bucket := "test-bucket"
	projectID := "test-project"
	audience := "http://test-audience"

	deployPort := freePort(t)
	caddyPort := freePort(t)
	adminPort := freePort(t)

	env := append(os.Environ(),
		"STORAGE_EMULATOR_HOST="+strings.TrimPrefix(gcs.URL(), "http://"),
		"CONFIG_BUCKET="+bucket,
		"CADDYGEE_AUDIENCE="+audience,
		"CADDYGEE_BYPASS_AUTH=1",
		// Bypass Google OIDC validation for verify_google_idtoken and
		// skip real ADC for service_callout audience token sources.
		// Never set in production.
		"CADDYGEE_BYPASS_IDTOKEN=1",
		"CADDYGEE_STATIC_OUTBOUND_TOKEN=test-mesh-token",
		"DEPLOY_PORT="+deployPort,
		"CADDY_ADMIN=localhost:"+adminPort,
		// Test upstreams run on 127.0.0.1, which the fragment policy rejects
		// in production.
		"CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS=1",
		"CADDY_BIN="+caddyBin,
		"CADDYFILE_PATH="+caddyfilePath,
		"LISTEN_ADDRESS=:"+caddyPort,
		"ENVIRONMENT_NAME="+envName,
		// Strip any ADC that might interfere with the emulator.
		"GOOGLE_APPLICATION_CREDENTIALS=",
	)
	env = append(env, extraEnv...)

	srvCmd := exec.Command(caddygeeSrvBin)
	srvCmd.Env = env
	srvCmd.Dir = workDir
	srvCmd.Stdout = newTestLog(t, "[server] ")
	srvCmd.Stderr = newTestLog(t, "[server] ")
	if err := srvCmd.Start(); err != nil {
		t.Fatalf("starting caddygee-server: %v", err)
	}
	t.Cleanup(func() { srvCmd.Process.Kill(); srvCmd.Wait() })

	// Wait for caddygee-server to write initial Caddyfile.
	if err := waitForFile(caddyfilePath, 10*time.Second); err != nil {
		t.Fatalf("waiting for initial Caddyfile: %v", err)
	}

	// Start caddy with the generated Caddyfile.
	caddyCmd := exec.Command(caddyBin, "run", "--config", caddyfilePath, "--adapter", "caddyfile")
	caddyCmd.Env = append(env, "CADDYFILE_PATH="+caddyfilePath)
	caddyCmd.Dir = workDir
	caddyLog := newTestLog(t, "[caddy] ")
	caddyCmd.Stdout = caddyLog
	caddyCmd.Stderr = caddyLog
	if err := caddyCmd.Start(); err != nil {
		t.Fatalf("starting caddy: %v", err)
	}
	t.Cleanup(func() { caddyCmd.Process.Kill(); caddyCmd.Wait() })

	h := &gatewayHandle{
		t:          t,
		srvCmd:     srvCmd,
		caddyCmd:   caddyCmd,
		deployPort: deployPort,
		caddyPort:  caddyPort,
		adminPort:  adminPort,
		bucket:     bucket,
		workDir:    workDir,
		gcs:        gcs,
		projectID:  projectID,
		caddyLog:   caddyLog,
	}

	// Wait for caddy admin API to be ready.
	if err := waitForHTTP("http://localhost:"+adminPort+"/config/", 15*time.Second); err != nil {
		t.Fatalf("caddy admin not ready: %v", err)
	}
	// Wait for caddy to start serving.
	if err := waitForTCP("localhost:"+caddyPort, 10*time.Second); err != nil {
		t.Fatalf("caddy not listening: %v", err)
	}

	return h
}

// IssueDebugToken calls POST /debug-token on the deploy server using bypass auth
// (project ID as the Bearer token). Returns the issued token string.
func (h *gatewayHandle) IssueDebugToken() string {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodPost,
		"http://localhost:"+h.deployPort+"/debug-token", nil)
	if err != nil {
		h.t.Fatalf("building debug-token request: %v", err)
	}
	// In bypass mode the bearer token is used as the project/identity value.
	req.Header.Set("Authorization", "Bearer "+h.projectID)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("POST /debug-token: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("POST /debug-token returned %d: %s", resp.StatusCode, body)
	}
	return strings.TrimSpace(string(body))
}

// Deploy transpiles apiproxy at bundlePath, substitutes upstreamURL for
// UPSTREAM_PLACEHOLDER, and POSTs the fragment to caddygee-server.
func (h *gatewayHandle) Deploy(bundlePath, serviceName, upstreamURL string) {
	h.t.Helper()

	// Resolve bundlePath relative to module root if not absolute.
	if !filepath.IsAbs(bundlePath) {
		bundlePath = filepath.Join(moduleRoot, bundlePath)
	}

	// Transpile to fragment.
	fragPath := filepath.Join(h.t.TempDir(), serviceName+".caddyfile")
	transpileCmd := exec.Command(
		"go", "run", "./cmd/caddygee",
		"transpile", "--input", bundlePath, "--fragment", "--output", fragPath,
	)
	transpileCmd.Dir = moduleRoot
	out, err := transpileCmd.CombinedOutput()
	if err != nil {
		h.t.Fatalf("transpile %s: %v\n%s", serviceName, err, out)
	}

	frag, err := os.ReadFile(fragPath)
	if err != nil {
		h.t.Fatalf("reading fragment: %v", err)
	}

	// Substitute upstream placeholder.
	frag = bytes.ReplaceAll(frag, []byte("http://UPSTREAM_PLACEHOLDER"), []byte(upstreamURL))

	// POST to deploy endpoint. In bypass mode the Bearer token IS the project ID.
	req, err := http.NewRequest(http.MethodPost,
		"http://localhost:"+h.deployPort+"/deploy",
		bytes.NewReader(frag),
	)
	if err != nil {
		h.t.Fatalf("building deploy request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.projectID)
	req.Header.Set("X-Service-Name", serviceName)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("deploy request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("deploy returned %d: %s", resp.StatusCode, body)
	}

	// Give caddy a moment to apply the new config.
	time.Sleep(200 * time.Millisecond)
}

// DeployWithSubs is like Deploy but applies additional byte-level substitutions
// to the fragment before posting. subs maps old → new (both as byte slices).
func (h *gatewayHandle) DeployWithSubs(bundlePath, serviceName, upstreamURL string, subs map[string]string) {
	h.t.Helper()

	if !filepath.IsAbs(bundlePath) {
		bundlePath = filepath.Join(moduleRoot, bundlePath)
	}

	fragPath := filepath.Join(h.t.TempDir(), serviceName+".caddyfile")
	transpileCmd := exec.Command(
		"go", "run", "./cmd/caddygee",
		"transpile", "--input", bundlePath, "--fragment", "--output", fragPath,
	)
	transpileCmd.Dir = moduleRoot
	out, err := transpileCmd.CombinedOutput()
	if err != nil {
		h.t.Fatalf("transpile %s: %v\n%s", serviceName, err, out)
	}

	frag, err := os.ReadFile(fragPath)
	if err != nil {
		h.t.Fatalf("reading fragment: %v", err)
	}

	frag = bytes.ReplaceAll(frag, []byte("http://UPSTREAM_PLACEHOLDER"), []byte(upstreamURL))
	for old, new := range subs {
		frag = bytes.ReplaceAll(frag, []byte(old), []byte(new))
	}

	req, err := http.NewRequest(http.MethodPost,
		"http://localhost:"+h.deployPort+"/deploy",
		bytes.NewReader(frag),
	)
	if err != nil {
		h.t.Fatalf("building deploy request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.projectID)
	req.Header.Set("X-Service-Name", serviceName)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("deploy request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("deploy returned %d: %s", resp.StatusCode, body)
	}

	time.Sleep(200 * time.Millisecond)
}

// DeployFragment posts a raw Caddyfile fragment string directly to caddygee-server
// without going through the transpiler. Used for caddygee-native directives
// (e.g. verify_google_idtoken) that don't originate from Apigee proxy bundles.
func (h *gatewayHandle) DeployFragment(serviceName, fragment string) {
	h.t.Helper()

	req, err := http.NewRequest(http.MethodPost,
		"http://localhost:"+h.deployPort+"/deploy",
		strings.NewReader(fragment),
	)
	if err != nil {
		h.t.Fatalf("building deploy request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+h.projectID)
	req.Header.Set("X-Service-Name", serviceName)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("deploy request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		h.t.Fatalf("deploy returned %d: %s", resp.StatusCode, body)
	}

	time.Sleep(200 * time.Millisecond)
}

// GET performs a GET request against caddy's listener.
func (h *gatewayHandle) GET(path string, headers ...string) *http.Response {
	h.t.Helper()
	req, err := http.NewRequest(http.MethodGet,
		"http://localhost:"+h.caddyPort+path, nil)
	if err != nil {
		h.t.Fatalf("building request: %v", err)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("GET %s: %v", path, err)
	}
	return resp
}

// helpers

// usedPorts stops freePort handing out a port twice. The listener is closed
// before the port is used, so the OS can otherwise return it again.
var (
	usedPortsMu sync.Mutex
	usedPorts   = map[string]bool{}
)

func freePort(t *testing.T) string {
	t.Helper()
	usedPortsMu.Lock()
	defer usedPortsMu.Unlock()
	for range 100 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("finding free port: %v", err)
		}
		_, port, _ := net.SplitHostPort(l.Addr().String())
		l.Close()
		if !usedPorts[port] {
			usedPorts[port] = true
			return port
		}
	}
	t.Fatal("no unused free port after 100 attempts")
	return ""
}

func waitForFile(path string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for %s", path)
}

func waitForTCP(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for TCP %s", addr)
}

func waitForHTTP(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("timeout waiting for HTTP %s", url)
}

// testLog redirects subprocess output to t.Log.
// It also supports watching for lines containing a given substring.
type testLog struct {
	t       *testing.T
	prefix  string
	buf     strings.Builder
	mu      sync.Mutex
	watches []logWatch
}

type logWatch struct {
	substr string
	ch     chan string
}

func newTestLog(t *testing.T, prefix string) *testLog {
	return &testLog{t: t, prefix: prefix}
}

// Watch returns a channel that receives (at most once) the first log line
// containing substr. The channel is buffered (size 1) so the sender never
// blocks even if the caller is slow.
func (l *testLog) Watch(substr string) <-chan string {
	ch := make(chan string, 1)
	l.mu.Lock()
	l.watches = append(l.watches, logWatch{substr: substr, ch: ch})
	l.mu.Unlock()
	return ch
}

func (l *testLog) Write(p []byte) (int, error) {
	l.buf.Write(p)
	for {
		s := l.buf.String()
		idx := strings.IndexByte(s, '\n')
		if idx < 0 {
			break
		}
		line := s[:idx]
		l.t.Log(l.prefix + line)
		l.buf.Reset()
		l.buf.WriteString(s[idx+1:])

		// Notify any active watches.
		l.mu.Lock()
		remaining := l.watches[:0]
		for _, w := range l.watches {
			if strings.Contains(line, w.substr) {
				select {
				case w.ch <- line:
				default:
				}
				// Remove fired watch.
			} else {
				remaining = append(remaining, w)
			}
		}
		l.watches = remaining
		l.mu.Unlock()
	}
	return len(p), nil
}

func (f *fakeGCS) handleDelete(w http.ResponseWriter, r *http.Request, bucket, name string) {
	f.mu.Lock()
	if !f.generationMatches(r, bucket+"/"+name) {
		f.mu.Unlock()
		http.Error(w, "precondition failed", http.StatusPreconditionFailed)
		return
	}
	_, ok := f.objects[bucket+"/"+name]
	f.remove(bucket + "/" + name)
	f.mu.Unlock()
	if !ok {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// generationMatches applies an ifGenerationMatch precondition; 0 means the
// object must not exist. Caller holds f.mu.
func (f *fakeGCS) generationMatches(r *http.Request, key string) bool {
	raw := r.URL.Query().Get("ifGenerationMatch")
	if raw == "" {
		return true
	}
	var want int64
	if _, err := fmt.Sscan(raw, &want); err != nil {
		return false
	}
	return f.gens[key] == want
}
