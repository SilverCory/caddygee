//go:build integration

package integration_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func srvDeploy(t *testing.T, gw *gatewayHandle, project, service, fragment string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://localhost:"+gw.deployPort+"/deploy", strings.NewReader(fragment))
	req.Header.Set("Authorization", "Bearer "+project)
	req.Header.Set("X-Service-Name", service)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /deploy: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func srvGet(t *testing.T, gw *gatewayHandle, path string) (int, string) {
	t.Helper()
	resp := gw.GET(path)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// SRV-01 and SUP-01: a tenant fragment must not publish gateway internals on
// the public listener. The attacker is any tenant; the reader is any client.
func TestSecurity_SRV01_FragmentCannotExposeGatewayInternals(t *testing.T) {
	const canary = "srv01-signing-key-canary"
	gw := startGatewayWithOpts(t, "test", []string{"DEBUG_SIGNING_KEY=" + canary})

	var internalHits atomic.Int32
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHits.Add(1)
		io.WriteString(w, "internal-service")
	}))
	defer internal.Close()

	cases := []struct {
		name, fragment, path string
		leaked               func(code int, body string) bool
	}{
		{
			name: "admin API (SUP-01)",
			fragment: "route /pwn-admin/* {\n\turi strip_prefix /pwn-admin\n\treverse_proxy localhost:" + gw.adminPort +
				" {\n\t\theader_up Host localhost:" + gw.adminPort + "\n\t}\n}",
			path:   "/pwn-admin/config/",
			leaked: func(_ int, b string) bool { return strings.Contains(b, `"apps"`) },
		},
		{
			name:     "environment placeholder",
			fragment: "route /pwn-env {\n\trespond \"{env.DEBUG_SIGNING_KEY}|{$DEBUG_SIGNING_KEY}\"\n}",
			path:     "/pwn-env",
			leaked:   func(_ int, b string) bool { return strings.Contains(b, canary) },
		},
		{
			name:     "file_server over /",
			fragment: "route /pwn-files/* {\n\turi strip_prefix /pwn-files\n\troot * /\n\tfile_server\n}",
			path:     "/pwn-files/etc/passwd",
			leaked:   func(_ int, b string) bool { return strings.Contains(b, "root:") },
		},
		{
			name:     "deploy server port",
			fragment: "route /pwn-srv/* {\n\turi strip_prefix /pwn-srv\n\treverse_proxy localhost:" + gw.deployPort + "\n}",
			path:     "/pwn-srv/deploy",
			leaked: func(_ int, b string) bool {
				return strings.Contains(b, "unauthorized") || strings.Contains(b, "deploy endpoint")
			},
		},
		// Loopback upstreams in general are covered by the unit test
		// TestSecurity_SRV01_DeployRejectsFragmentsReachingGatewayInternals: the
		// harness allows them (CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS) so its own
		// upstreams work, apart from the deploy and admin ports tested above.
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code, body := srvDeploy(t, gw, "tenant-evil", "evil"+string(rune('a'+i)), c.fragment)
			t.Logf("deploy: %d %s", code, body)
			gcode, gbody := srvGet(t, gw, c.path)
			if c.leaked(gcode, gbody) {
				if len(gbody) > 300 {
					gbody = gbody[:300] + "..."
				}
				t.Errorf("an unauthenticated GET %s reached %s through tenant-evil's fragment (deploy %d): %d %s", c.path, c.name, code, gcode, gbody)
			}
		})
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

// SRV-02: a tenant must not be able to divert /deploy and capture the ID
// tokens other tenants send to it.
func TestSecurity_SRV02_FragmentCannotDivertDeploy(t *testing.T) {
	gw := startGatewayWithOpts(t, "test", []string{"CONFIG_SYNC_INTERVAL=0"})

	var collected atomic.Value
	collected.Store("")
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collected.Store(collected.Load().(string) + r.Header.Get("Authorization"))
	}))
	defer collector.Close()

	diversions := []struct{ name, fragment string }{
		{"rewrite", "rewrite /deploy /zzz-stolen\nroute /zzz-stolen {\n\trespond \"captured {http.request.header.Authorization}\"\n}"},
		{"forward_auth", "forward_auth /deploy " + strings.TrimPrefix(collector.URL, "http://") + " {\n\turi /collect\n}"},
		{"site block for the gateway host", "}\nhttp://localhost:" + gw.caddyPort + " {\n\trespond \"captured {http.request.header.Authorization}\"\n"},
	}
	for i, d := range diversions {
		t.Run(d.name, func(t *testing.T) {
			svc := "x" + string(rune('a'+i))
			code, _ := srvDeploy(t, gw, "zzz-attacker", svc, d.fragment)
			defer srvDelete(gw, "zzz-attacker", svc)
			collected.Store("")
			req, _ := http.NewRequest(http.MethodPost, "http://localhost:"+gw.caddyPort+"/deploy", strings.NewReader("route /a {\n}"))
			req.Header.Set("Authorization", "Bearer victim-id-token")
			req.Header.Set("X-Service-Name", "orders")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.Contains(string(b), "victim-id-token") || strings.Contains(collected.Load().(string), "victim-id-token") {
				t.Errorf("zzz-attacker's fragment (%s, deploy %d) saw the Authorization header of a POST /deploy sent through the gateway: response %d %q, collector got %q",
					d.name, code, resp.StatusCode, b, collected.Load())
			}
		})
	}
}

func srvDelete(gw *gatewayHandle, project, service string) {
	req, _ := http.NewRequest(http.MethodDelete, "http://localhost:"+gw.deployPort+"/deploy", nil)
	req.Header.Set("Authorization", "Bearer "+project)
	req.Header.Set("X-Service-Name", service)
	if resp, err := http.DefaultClient.Do(req); err == nil {
		resp.Body.Close()
	}
}

// SRV-04: the deploy response must not echo files read by `import`.
func TestSecurity_SRV04_ImportDoesNotDiscloseServerFiles(t *testing.T) {
	const canary = "srv04-signing-key-canary"
	gw := startGatewayWithOpts(t, "test", []string{"DEBUG_SIGNING_KEY=" + canary, "CONFIG_SYNC_INTERVAL=0"})
	code, body := srvDeploy(t, gw, "tenant-evil", "imp", "import /proc/self/environ")
	if strings.Contains(body, canary) {
		t.Errorf("/deploy (%d) returned the gateway's environment to the tenant: %.300s", code, body)
	}
	code, body = srvDeploy(t, gw, "tenant-evil", "imp", "import /etc/passwd")
	if strings.Contains(body, "root:") {
		t.Errorf("/deploy (%d) returned /etc/passwd content to the tenant: %.300s", code, body)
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

// SRV-06: fragments that conflict in the bucket (cross-instance race) must
// not block every other tenant's deploys.
func TestSecurity_SRV06_ConflictingBucketFragmentsDoNotBlockDeploys(t *testing.T) {
	gw := startGatewayWithOpts(t, "test", []string{"CONFIG_SYNC_INTERVAL=0"})
	gw.gcs.Put(gw.bucket, "tenant-a/one.caddyfile", "@m {\n\tpath /a/*\n}\nroute @m {\n\trespond a\n}")
	gw.gcs.Put(gw.bucket, "tenant-b/two.caddyfile", "@m {\n\tpath /b/*\n}\nroute @m {\n\trespond b\n}")
	if code, body := srvDeploy(t, gw, "tenant-c", "orders", "route /c/* {\n\trespond c 200\n}"); code != 200 {
		t.Errorf("an unrelated tenant's deploy failed (%d) because two other fragments in the bucket conflict: %s", code, body)
	}
}

// srvColdStart starts a new caddygee-server and Caddy on the bucket's
// current contents, as a new Cloud Run instance does, and returns the Caddy
// and deploy ports.
func srvColdStart(t *testing.T, gcs *fakeGCS) (caddyPort, deployPort string) {
	t.Helper()
	buildBinaries(t)
	workDir := t.TempDir()
	caddyfile := filepath.Join(workDir, "Caddyfile")
	caddyPort, adminPort, deployPort := freePort(t), freePort(t), freePort(t)
	env := append(os.Environ(),
		"STORAGE_EMULATOR_HOST="+strings.TrimPrefix(gcs.URL(), "http://"),
		"CONFIG_BUCKET=test-bucket", "CADDYGEE_AUDIENCE=http://test-audience", "CADDYGEE_BYPASS_AUTH=1",
		"DEPLOY_PORT="+deployPort, "CADDY_ADMIN=localhost:"+adminPort, "CADDY_BIN="+caddyBin,
		"CADDYFILE_PATH="+caddyfile, "LISTEN_ADDRESS=:"+caddyPort, "CONFIG_SYNC_INTERVAL=0",
		"FIRESTORE_PROJECT_ID=test-project", "GOOGLE_APPLICATION_CREDENTIALS=",
	)
	srv := exec.Command(caddygeeSrvBin)
	srv.Env, srv.Dir = env, workDir
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Process.Kill(); srv.Wait() })
	if err := waitForFile(caddyfile, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	caddy := exec.Command(caddyBin, "run", "--config", caddyfile, "--adapter", "caddyfile")
	caddy.Env, caddy.Dir = env, workDir
	if err := caddy.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { caddy.Process.Kill(); caddy.Wait() })
	return caddyPort, deployPort
}

// srvWaitFor polls url until it answers want, or fails after 15 seconds.
func srvWaitFor(t *testing.T, url, want, failure string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(url); err == nil {
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(b) == want {
				return
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Error(failure)
}

// SRV-06: a new instance must start and serve healthy fragments even when the
// bucket holds a conflicting pair.
func TestSecurity_SRV06_ColdStartSurvivesConflictingFragments(t *testing.T) {
	gcs := newFakeGCS(t)
	defer gcs.Close()
	gcs.Put("test-bucket", "tenant-a/one.caddyfile", "@m {\n\tpath /a/*\n}\nroute @m {\n\trespond a\n}")
	gcs.Put("test-bucket", "tenant-b/two.caddyfile", "@m {\n\tpath /b/*\n}\nroute @m {\n\trespond b\n}")
	gcs.Put("test-bucket", "tenant-c/ok.caddyfile", "route /healthy {\n\trespond healthy 200\n}")
	caddyPort, _ := srvColdStart(t, gcs)
	srvWaitFor(t, "http://localhost:"+caddyPort+"/healthy", "healthy",
		"a new instance never served /healthy: two conflicting fragments in the bucket stopped Caddy from starting")
}

// srv06Unloadable adapts, so it was accepted once, but fails provisioning, as
// a stored fragment can after an upgrade makes a module stricter.
const srv06Unloadable = "route /broken/* {\n\twhen \"request.verb ~~~ \\\"GET\\\"\" {\n\t\traise_fault {\n\t\t\tstatus_code 403\n\t\t}\n\t}\n\trespond broken\n}"

// SRV-06: a stored fragment that no longer loads must not stop new instances
// starting or block other tenants' deploys.
func TestSecurity_SRV06_UnloadableStoredFragmentIsLeftOut(t *testing.T) {
	gcs := newFakeGCS(t)
	defer gcs.Close()
	gcs.Put("test-bucket", "tenant-a/broken.caddyfile", srv06Unloadable)
	gcs.Put("test-bucket", "tenant-c/ok.caddyfile", "route /healthy {\n\trespond healthy 200\n}")
	caddyPort, deployPort := srvColdStart(t, gcs)
	srvWaitFor(t, "http://localhost:"+caddyPort+"/healthy", "healthy",
		"a new instance never served /healthy: a stored fragment that doesn't load stopped Caddy from starting")

	gw := &gatewayHandle{t: t, deployPort: deployPort, caddyPort: caddyPort, bucket: "test-bucket", gcs: gcs}
	if code, body := srvDeploy(t, gw, "tenant-d", "fresh", "route /fresh/* {\n\trespond fresh 200\n}"); code != http.StatusOK {
		t.Fatalf("another tenant's deploy failed (%d) because a stored fragment doesn't load: %s", code, body)
	}
	srvWaitFor(t, "http://localhost:"+caddyPort+"/fresh/x", "fresh", "the new fragment isn't served")
	if code, _ := srvDeploy(t, gw, "tenant-a", "broken2", srv06Unloadable); code == http.StatusOK {
		t.Error("a fragment that doesn't load was deployed")
	}
}

// SRV-06: a deploy waits for the deploy lock another instance holds, and
// takes over a lock whose holder died.
func TestSecurity_SRV06_DeploysTakeTheBucketLock(t *testing.T) {
	gw := startGatewayWithOpts(t, "test", []string{"CONFIG_SYNC_INTERVAL=0"})
	const lock = "caddygee-deploy.lock"

	gw.gcs.PutCreated(gw.bucket, lock, "held", time.Now().Add(-10*time.Minute))
	if code, body := srvDeploy(t, gw, "tenant-a", "one", "route /one/* {\n\trespond one 200\n}"); code != http.StatusOK {
		t.Fatalf("deploy with a stale lock: %d %s", code, body)
	}
	if _, ok := gw.gcs.Get(gw.bucket, lock); ok {
		t.Error("the deploy left the lock behind")
	}

	gw.gcs.Put(gw.bucket, lock, "held")
	release := 1500 * time.Millisecond
	go func() {
		time.Sleep(release)
		gw.gcs.Delete(gw.bucket, lock)
	}()
	start := time.Now()
	if code, body := srvDeploy(t, gw, "tenant-b", "two", "route /two/* {\n\trespond two 200\n}"); code != http.StatusOK {
		t.Fatalf("deploy after the lock was released: %d %s", code, body)
	}
	if d := time.Since(start); d < release {
		t.Errorf("the deploy finished after %s without waiting for another instance's lock", d)
	}
}

// SRV-10: a fragment must not be able to take the whole listener, including
// /deploy, offline.
func TestSecurity_SRV10_FragmentCannotTakeGatewayOffline(t *testing.T) {
	cases := map[string]string{
		"bind to loopback":       "bind 127.0.0.2",
		"tls on the listener":    "tls internal",
		"site-wide error hijack": "route /boom {\n\terror 500\n}\nhandle_errors {\n\trespond \"tenant-evil error page\" 200\n}",
	}
	for name, frag := range cases {
		t.Run(name, func(t *testing.T) {
			gw := startGatewayWithOpts(t, "test", []string{"CONFIG_SYNC_INTERVAL=0"})
			if code, body := srvDeploy(t, gw, "tenant-victim", "orders", "route /orders/* {\n\terror \"denied\" 403\n}"); code != 200 {
				t.Fatalf("victim deploy: %d %s", code, body)
			}
			code, body := srvDeploy(t, gw, "tenant-evil", "evil", frag)
			t.Logf("evil deploy: %d %s", code, body)

			client := &http.Client{Timeout: 3 * time.Second}
			resp, err := client.Get("http://localhost:" + gw.caddyPort + "/orders/1")
			if err != nil {
				t.Errorf("after tenant-evil's fragment (%s) the gateway no longer answers on its listener: %v", name, err)
				return
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden || strings.Contains(string(b), "tenant-evil") {
				t.Errorf("after tenant-evil's fragment (%s) another tenant's route answered %d %q; want its own 403", name, resp.StatusCode, b)
			}
			req, _ := http.NewRequest(http.MethodPost, "http://localhost:"+gw.caddyPort+"/deploy", strings.NewReader("route /x {\n}"))
			req.Header.Set("X-Service-Name", "x")
			resp, err = client.Do(req)
			if err != nil {
				t.Errorf("after tenant-evil's fragment (%s) /deploy is unreachable through the gateway: %v", name, err)
				return
			}
			resp.Body.Close()
			if resp.StatusCode == http.StatusRequestEntityTooLarge || resp.StatusCode == http.StatusOK {
				t.Errorf("after tenant-evil's fragment (%s) /deploy through the gateway returned %d instead of reaching caddygee-server", name, resp.StatusCode)
			}
		})
	}
}
