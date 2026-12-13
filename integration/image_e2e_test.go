//go:build integration && e2e

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
)

// TestImageE2E runs the Docker image the release ships, as a pipeline would
// use it: the image's caddygee-cli transpiles Apigee bundles and deploys them
// through the gateway's public /deploy route, the admin API issues keys, and
// requests go through the gateway to an upstream. The container uses host
// networking so it can reach the fake GCS, the Firestore emulator and the
// upstream on 127.0.0.1, which needs Linux.
//
// It needs docker and FIRESTORE_EMULATOR_HOST. CADDYGEE_E2E_IMAGE names an
// image to test instead of building one.
func TestImageE2E(t *testing.T) {
	emulator := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if emulator == "" {
		t.Fatal("FIRESTORE_EMULATOR_HOST must point at a Firestore emulator, e.g. gcloud emulators firestore start --host-port=127.0.0.1:8681")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required")
	}

	e := &imgEnv{
		t:         t,
		image:     imgBuild(t),
		work:      t.TempDir(),
		fsProject: fmt.Sprintf("e2e-%d", time.Now().UnixNano()%1_000_000_000),
		gcs:       newFakeGCS(nil),
		upstream:  newImgUpstream(t),
	}
	defer e.gcs.Close()
	e.listenPort, e.deployPort = freePort(t), freePort(t)
	e.env = []string{
		"CONFIG_BUCKET=e2e-bucket",
		"STORAGE_EMULATOR_HOST=" + strings.TrimPrefix(e.gcs.URL(), "http://"),
		"FIRESTORE_PROJECT_ID=" + e.fsProject,
		"FIRESTORE_EMULATOR_HOST=" + emulator,
		"CADDYGEE_AUDIENCE=http://gateway.e2e.invalid",
		"CADDYGEE_BYPASS_AUTH=1",
		"CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS=1",
		"LISTEN_ADDRESS=:" + e.listenPort,
		"DEPLOY_PORT=" + e.deployPort,
		"ENVIRONMENT_NAME=e2e",
		"CONFIG_SYNC_INTERVAL=2s",
	}

	fs, err := firestore.NewClient(context.Background(), e.fsProject)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if _, err := fs.Collection("kvm").Doc(imgOrders+"__e2e-config").Set(context.Background(), map[string]any{"backend.name": "from-firestore"}); err != nil {
		t.Fatalf("seeding the KVM map: %v", err)
	}

	e.writeBundles()
	e.start()
	defer func() {
		if t.Failed() {
			t.Logf("container logs:\n%s", imgTail(e.logs()))
		}
	}()

	t.Run("health and unrouted requests", func(t *testing.T) {
		e.expect(t, "GET", "/health", nil, 200)
		e.expect(t, "GET", "/nothing-here", nil, 404)
	})

	t.Run("image CLI transpiles bundles", func(t *testing.T) {
		for project, bundles := range map[string][]string{imgOrders: {"orders-api"}, imgStock: {"inventory-api"}} {
			for _, b := range bundles {
				if out, err := e.cli("", "transpile", "--input", "/work/bundles/"+b+"/apiproxy", "--fragment",
					"--output", "/work/deploy/"+project+"/"+b+".caddyfile"); err != nil {
					t.Fatalf("transpile %s: %v\n%s", b, err, out)
				}
			}
		}
	})

	t.Run("image CLI deploys through the public /deploy route", func(t *testing.T) {
		for _, project := range []string{imgOrders, imgStock} {
			if out, err := e.deploy(project, "--changed-only"); err != nil {
				t.Fatalf("deploy as %s: %v\n%s", project, err, out)
			}
		}
		if out, err := e.deploy(imgOrders, "--changed-only"); err != nil || !strings.Contains(out, "unchanged") {
			t.Errorf("redeploying unchanged fragments: err=%v, want them reported unchanged:\n%s", err, out)
		}
	})

	var ordersKey, stockKey string
	t.Run("admin API issues keys", func(t *testing.T) {
		ordersKey = e.issueKey(t, imgOrders, "orders-product", []string{"/orders/v1"})
		stockKey = e.issueKey(t, imgStock, "stock-product", []string{"/inventory"})
	})

	t.Run("API key, KVM and assign_message reach the upstream", func(t *testing.T) {
		body := e.expect(t, "GET", "/orders/v1/items", map[string]string{"x-api-key": ordersKey}, 200)
		if body != "upstream /items" {
			t.Errorf("body %q, want the upstream's answer for /items (base path stripped)", body)
		}
		h := e.upstream.last()
		if h.Get("X-Gateway") != "caddygee" || h.Get("X-Backend-Name") != "from-firestore" {
			t.Errorf("upstream headers X-Gateway=%q X-Backend-Name=%q, want caddygee and the Firestore KVM value", h.Get("X-Gateway"), h.Get("X-Backend-Name"))
		}
		e.expect(t, "GET", "/orders/v1/items", nil, 401)
		e.expect(t, "GET", "/orders/v1/items", map[string]string{"x-api-key": "not-a-key"}, 401)
	})

	t.Run("another project's key is rejected", func(t *testing.T) {
		e.expect(t, "GET", "/orders/v1/items", map[string]string{"x-api-key": stockKey}, 401)
		body := e.expect(t, "GET", "/inventory/levels", nil, 200)
		if body != "upstream /levels" || e.upstream.last().Get("X-Service") != "inventory" {
			t.Errorf("inventory-api: body %q, X-Service %q", body, e.upstream.last().Get("X-Service"))
		}
	})

	t.Run("flows, faults and NoRoute", func(t *testing.T) {
		key := map[string]string{"x-api-key": ordersKey}
		e.expect(t, "DELETE", "/orders/v1/items/1", key, 403)
		e.expect(t, "PUT", "/orders/v1/items/1", key, 404)
		hits := e.upstream.count()
		e.expect(t, "GET", "/orders/v1/items", map[string]string{"x-api-key": ordersKey, "x-maintenance": "on"}, 200)
		if e.upstream.count() != hits {
			t.Error("a request matching the NoRoute RouteRule reached the upstream")
		}
	})

	t.Run("quota", func(t *testing.T) {
		key := map[string]string{"x-api-key": ordersKey}
		e.expect(t, "POST", "/orders/v1/items", key, 200)
		e.expect(t, "POST", "/orders/v1/items", key, 200)
		e.expect(t, "POST", "/orders/v1/items", key, 429)
	})

	t.Run("ambiguous paths are rejected", func(t *testing.T) {
		e.expect(t, "GET", "/orders/v1/..%2fitems", map[string]string{"x-api-key": ordersKey}, 400)
		e.expect(t, "GET", "/inventory//levels", nil, 400)
	})

	t.Run("a project can't take another project's path", func(t *testing.T) {
		code, body := e.rawDeploy(imgStock, "takeover", "route /orders/v1/admin/* {\n\trespond \"stolen\" 200\n}")
		if code != http.StatusConflict {
			t.Errorf("deploy over another project's path: %d %s, want 409", code, body)
		}
	})

	t.Run("access log has no credentials", func(t *testing.T) {
		logs := e.logs()
		if !strings.Contains(logs, `"msg":"handled request"`) || !strings.Contains(logs, `"path":"/orders/v1/items"`) {
			t.Errorf("no access log line for /orders/v1/items:\n%s", imgTail(logs))
		}
		if strings.Contains(logs, ordersKey) || strings.Contains(logs, stockKey) {
			t.Error("an API key appears in the container's logs")
		}
	})

	t.Run("check and migrate", func(t *testing.T) {
		out, err := e.exec("caddygee-server", "check")
		if err != nil || !strings.Contains(out, "SERVED   "+imgOrders+"/orders-api.caddyfile") {
			t.Errorf("caddygee-server check: %v\n%s", err, out)
		}
		out, err = e.exec("caddygee-server", "migrate")
		if err != nil || !strings.Contains(out, "Nothing left to migrate") {
			t.Errorf("caddygee-server migrate: %v\n%s", err, out)
		}
	})

	t.Run("a new instance serves the stored config", func(t *testing.T) {
		e.restart()
		e.expect(t, "GET", "/orders/v1/items", map[string]string{"x-api-key": ordersKey}, 200)
		e.expect(t, "GET", "/inventory/levels", nil, 200)
	})

	t.Run("prune removes fragments no longer in the directory", func(t *testing.T) {
		extra := filepath.Join(e.work, "deploy", imgOrders, "orders-status.caddyfile")
		if err := os.WriteFile(extra, []byte("route /orders-status/* {\n\trespond \"up\" 200\n}"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := e.deploy(imgOrders, "--changed-only"); err != nil {
			t.Fatalf("deploy: %v\n%s", err, out)
		}
		e.expect(t, "GET", "/orders-status/x", nil, 200)
		os.Remove(extra)
		if out, err := e.deploy(imgOrders, "--changed-only", "--prune"); err != nil {
			t.Fatalf("deploy --prune: %v\n%s", err, out)
		}
		e.expect(t, "GET", "/orders-status/x", nil, 404)
		e.expect(t, "GET", "/orders/v1/items", map[string]string{"x-api-key": ordersKey}, 200)
	})
}

const (
	imgOrders = "orders-team"
	imgStock  = "stock-team"
)

type imgEnv struct {
	t                      *testing.T
	image, work, fsProject string
	listenPort, deployPort string
	env                    []string
	container              string
	gcs                    *fakeGCS
	upstream               *imgUpstream
}

// imgBuild builds the image from the repository's Dockerfile, unless
// CADDYGEE_E2E_IMAGE names one.
func imgBuild(t *testing.T) string {
	if img := os.Getenv("CADDYGEE_E2E_IMAGE"); img != "" {
		return img
	}
	gomod, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatal(err)
	}
	tag := fmt.Sprintf("caddygee-e2e:%d", time.Now().UnixNano())
	cmd := exec.Command("docker", "build", "-t", tag, filepath.Dir(strings.TrimSpace(string(gomod))))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("docker build: %v\n%s", err, imgTail(string(out)))
	}
	t.Cleanup(func() { exec.Command("docker", "rmi", "-f", tag).Run() })
	return tag
}

func (e *imgEnv) start() {
	e.t.Helper()
	e.container = fmt.Sprintf("caddygee-e2e-%d", time.Now().UnixNano())
	args := []string{"run", "-d", "--name", e.container, "--network", "host"}
	for _, kv := range e.env {
		args = append(args, "-e", kv)
	}
	if out, err := exec.Command("docker", append(args, e.image)...).CombinedOutput(); err != nil {
		e.t.Fatalf("docker run: %v\n%s", err, out)
	}
	name := e.container
	e.t.Cleanup(func() { exec.Command("docker", "rm", "-f", name).Run() })
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get("http://127.0.0.1:" + e.listenPort + "/health"); err == nil {
			resp.Body.Close()
			if resp.StatusCode == 200 {
				return
			}
		}
		time.Sleep(500 * time.Millisecond)
	}
	e.t.Fatalf("the container never became healthy:\n%s", imgTail(e.logs()))
}

// restart replaces the container with a new one, as a new instance or
// revision starts: it rebuilds its config from the bucket.
func (e *imgEnv) restart() {
	e.t.Helper()
	if out, err := exec.Command("docker", "rm", "-f", e.container).CombinedOutput(); err != nil {
		e.t.Fatalf("docker rm: %v\n%s", err, out)
	}
	e.start()
}

func (e *imgEnv) logs() string {
	out, _ := exec.Command("docker", "logs", e.container).CombinedOutput()
	return string(out)
}

func (e *imgEnv) exec(args ...string) (string, error) {
	out, err := exec.Command("docker", append([]string{"exec", e.container}, args...)...).CombinedOutput()
	return string(out), err
}

// cli runs the image's caddygee-cli with the work directory at /work.
func (e *imgEnv) cli(stdin string, args ...string) (string, error) {
	dargs := []string{"run", "--rm", "-i", "--network", "host",
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-v", e.work + ":/work", "--entrypoint", "caddygee-cli", e.image}
	cmd := exec.Command("docker", append(dargs, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// deploy deploys the project's directory through Caddy's /deploy route. With
// CADDYGEE_BYPASS_AUTH the token is the project ID.
func (e *imgEnv) deploy(project string, extra ...string) (string, error) {
	args := append([]string{"deploy", "--url", "http://127.0.0.1:" + e.listenPort + "/deploy",
		"--insecure", "--token-file", "-", "--dir", "/work/deploy/" + project}, extra...)
	return e.cli(project, args...)
}

func (e *imgEnv) rawDeploy(project, service, fragment string) (int, string) {
	req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+e.listenPort+"/deploy", strings.NewReader(fragment))
	req.Header.Set("Authorization", "Bearer "+project)
	req.Header.Set("X-Service-Name", service)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// admin calls the deploy server's admin API, which listens on loopback only.
func (e *imgEnv) admin(t *testing.T, project, path string, body any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+e.deployPort+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+project)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("POST %s as %s: %d %s", path, project, resp.StatusCode, raw)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("POST %s: %v: %s", path, err, raw)
	}
	return out
}

// issueKey creates a developer, a product for basePaths and an app, and
// returns the app's key.
func (e *imgEnv) issueKey(t *testing.T, project, product string, basePaths []string) string {
	t.Helper()
	dev := e.admin(t, project, "/developers", map[string]any{"email": "dev@" + project + ".example.com", "first_name": "E2E", "last_name": "Developer"})
	e.admin(t, project, "/products", map[string]any{"name": product, "display_name": product, "base_paths": basePaths})
	app := e.admin(t, project, "/apps", map[string]any{"name": product + "-app", "developer_id": dev["developer_id"], "product_ids": []string{product}})
	key, _ := app["consumer_key"].(string)
	if key == "" {
		t.Fatalf("no consumer_key in %v", app)
	}
	return key
}

// expect sends a request through the gateway and checks its status.
func (e *imgEnv) expect(t *testing.T, method, path string, headers map[string]string, want int) string {
	t.Helper()
	req, err := http.NewRequest(method, "http://127.0.0.1:"+e.listenPort+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the client from cleaning the path, so the gateway sees it as sent.
	req.URL.Opaque = path
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != want {
		t.Errorf("%s %s: %d %q, want %d", method, path, resp.StatusCode, b, want)
	}
	return string(b)
}

// writeBundles writes the Apigee bundles the test deploys, pointing their
// targets at the upstream.
func (e *imgEnv) writeBundles() {
	up := e.upstream.URL
	target := `<TargetEndpoint name="default"><HTTPTargetConnection><URL>` + up + `</URL></HTTPTargetConnection></TargetEndpoint>`
	e.writeFiles("bundles/orders-api/apiproxy", map[string]string{
		"proxies/default.xml": `<ProxyEndpoint name="default">
  <HTTPProxyConnection><BasePath>/orders/v1</BasePath></HTTPProxyConnection>
  <PreFlow name="PreFlow"><Request><Step><Name>CheckKey</Name></Step></Request></PreFlow>
  <Flows>
    <Flow name="read"><Condition>request.verb = "GET"</Condition><Request>
      <Step><Name>TagRequest</Name></Step><Step><Name>LoadConfig</Name></Step><Step><Name>ForwardBackendName</Name></Step>
    </Request></Flow>
    <Flow name="write"><Condition>request.verb = "POST"</Condition><Request><Step><Name>LimitWrites</Name></Step></Request></Flow>
    <Flow name="delete"><Condition>request.verb = "DELETE"</Condition><Request><Step><Name>Forbidden</Name></Step></Request></Flow>
  </Flows>
  <RouteRule name="maintenance"><Condition>request.header.x-maintenance = "on"</Condition></RouteRule>
  <RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
		"targets/default.xml":             target,
		"policies/CheckKey.xml":           `<VerifyAPIKey name="CheckKey"><APIKey ref="request.header.x-api-key"/></VerifyAPIKey>`,
		"policies/TagRequest.xml":         `<AssignMessage name="TagRequest"><AssignTo type="request" createNew="false"/><Set><Headers><Header name="X-Gateway">caddygee</Header></Headers></Set></AssignMessage>`,
		"policies/ForwardBackendName.xml": `<AssignMessage name="ForwardBackendName"><AssignTo type="request" createNew="false"/><Set><Headers><Header name="X-Backend-Name">{backend.name}</Header></Headers></Set></AssignMessage>`,
		"policies/LoadConfig.xml": `<KeyValueMapOperations name="LoadConfig" mapIdentifier="e2e-config">
  <InitialEntries><Entry><Key><Parameter>backend.name</Parameter></Key><Value>from-bundle</Value></Entry></InitialEntries>
  <Get assignTo="backend.name" index="1"><Key><Parameter>backend.name</Parameter></Key></Get>
</KeyValueMapOperations>`,
		"policies/LimitWrites.xml": `<Quota name="LimitWrites"><Allow count="2"/><Interval>1</Interval><TimeUnit>hour</TimeUnit><Identifier ref="verifyapikey.CheckKey.app_id"/></Quota>`,
		"policies/Forbidden.xml":   `<RaiseFault name="Forbidden"><FaultResponse><Set><StatusCode>403</StatusCode><ReasonPhrase>Forbidden</ReasonPhrase><Payload>{"error":"forbidden"}</Payload></Set></FaultResponse></RaiseFault>`,
	})
	e.writeFiles("bundles/inventory-api/apiproxy", map[string]string{
		"proxies/default.xml": `<ProxyEndpoint name="default">
  <HTTPProxyConnection><BasePath>/inventory</BasePath></HTTPProxyConnection>
  <PreFlow name="PreFlow"><Request><Step><Name>TagService</Name></Step></Request></PreFlow>
  <Flows><Flow name="read"><Condition>request.verb = "GET"</Condition></Flow></Flows>
  <RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
		"targets/default.xml":     target,
		"policies/TagService.xml": `<AssignMessage name="TagService"><AssignTo type="request" createNew="false"/><Set><Headers><Header name="X-Service">inventory</Header></Headers></Set></AssignMessage>`,
	})
	for _, p := range []string{imgOrders, imgStock} {
		if err := os.MkdirAll(filepath.Join(e.work, "deploy", p), 0o755); err != nil {
			e.t.Fatal(err)
		}
	}
}

func (e *imgEnv) writeFiles(dir string, files map[string]string) {
	for name, body := range files {
		p := filepath.Join(e.work, dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			e.t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			e.t.Fatal(err)
		}
	}
}

// imgUpstream answers "upstream <path>" and records each request's headers.
type imgUpstream struct {
	*httptest.Server
	mu      sync.Mutex
	headers []http.Header
}

func newImgUpstream(t *testing.T) *imgUpstream {
	u := &imgUpstream{}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.headers = append(u.headers, r.Header.Clone())
		u.mu.Unlock()
		fmt.Fprint(w, "upstream "+r.URL.Path)
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *imgUpstream) last() http.Header {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.headers) == 0 {
		return http.Header{}
	}
	return u.headers[len(u.headers)-1]
}

func (u *imgUpstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.headers)
}

func imgTail(s string) string {
	if len(s) > 6000 {
		return "…" + s[len(s)-6000:]
	}
	return s
}
