//go:build integration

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
	"testing"

	"cloud.google.com/go/firestore"

	"caddygee/internal/apikeys"
	"caddygee/modules/apigeecompat"
)

// memSecrets keeps key secrets in memory; Secret Manager has no emulator.
type memSecrets struct {
	versions map[string][]string
	readers  map[string][]string
	owners   map[string]string
}

func (m *memSecrets) Lookup(_ context.Context, id string) (*apikeys.SecretInfo, error) {
	if _, ok := m.versions[id]; !ok {
		return nil, nil
	}
	return &apikeys.SecretInfo{Managed: true, Owner: m.owners[id]}, nil
}
func (m *memSecrets) Create(_ context.Context, id, owner string) error {
	m.versions[id] = nil
	m.owners[id] = owner
	return nil
}
func (m *memSecrets) AddVersion(_ context.Context, id string, p []byte) error {
	m.versions[id] = append(m.versions[id], string(p))
	return nil
}
func (m *memSecrets) Readers(_ context.Context, id string) ([]string, error) {
	return m.readers[id], nil
}
func (m *memSecrets) SetReaders(_ context.Context, id string, r []string) error {
	m.readers[id] = r
	return nil
}
func (m *memSecrets) Delete(_ context.Context, id string) error { delete(m.versions, id); return nil }
func (m *memSecrets) latest(id string) string                   { v := m.versions[id]; return v[len(v)-1] }

// TestAPIKeys_SyncThenVerify syncs keys for two proxies into the Firestore
// emulator and checks the gateway accepts each key on its own proxy only.
// It needs FIRESTORE_EMULATOR_HOST, e.g. from
// gcloud emulators firestore start --host-port=127.0.0.1:8681
func TestAPIKeys_SyncThenVerify(t *testing.T) {
	emulator := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if emulator == "" {
		t.Skip("FIRESTORE_EMULATOR_HOST not set")
	}
	project := fmt.Sprintf("apikeys-%d", os.Getpid())

	ctx := context.Background()
	fs, err := firestore.NewClient(ctx, project)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()

	consumer := func(name string) apikeys.Consumer {
		return apikeys.Consumer{Name: name, Readers: []string{"user:a@example.com"}, Rotation: 1, Enabled: true}
	}
	apis := []apikeys.API{
		{Name: "orders-api", BasePaths: []string{"/orders-api"}, Consumers: []apikeys.Consumer{consumer("app")}},
		{Name: "bff-api", BasePaths: []string{"/bff"}, Consumers: []apikeys.Consumer{consumer("app")}},
	}
	secrets := &memSecrets{versions: map[string][]string{}, readers: map[string][]string{}, owners: map[string]string{}}
	var out bytes.Buffer
	// The harness deploys routes as test-project, so the keys must belong to it.
	if err := apikeys.Sync(ctx, apikeys.NewFirestoreStore(fs), secrets, apis, apikeys.Options{Owner: "test-project"}, &out); err != nil {
		t.Fatalf("sync: %v\n%s", err, out.String())
	}
	t.Log(out.String())
	ordersKey := secrets.latest(apikeys.SecretID(apikeys.AppID("orders-api", "app")))
	bffKey := secrets.latest(apikeys.SecretID(apikeys.AppID("bff-api", "app")))

	// A second sync against real Firestore finds nothing to change.
	out.Reset()
	if err := apikeys.Sync(ctx, apikeys.NewFirestoreStore(fs), secrets, apis, apikeys.Options{Owner: "test-project"}, &out); err != nil || out.Len() != 0 {
		t.Fatalf("second sync: err %v, changes:\n%s", err, out.String())
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, r.URL.Path)
	}))
	defer upstream.Close()

	gw := startGatewayWithOpts(t, "test", []string{
		"FIRESTORE_PROJECT_ID=" + project,
		"FIRESTORE_EMULATOR_HOST=" + emulator,
	})
	for _, name := range []string{"orders-api", "bff"} {
		gw.DeployFragment(name, fmt.Sprintf(`
	route /%[1]s/* {
		flow_state
		uri strip_prefix /%[1]s
		verify_api_key {
			api_key_ref request.header.x-api-key
			base_path /%[1]s
		}
		reverse_proxy %[2]s
	}`, name, upstream.URL))
	}

	for _, tc := range []struct {
		path, key string
		want      int
	}{
		{"/orders-api/health", ordersKey, http.StatusOK},
		{"/bff/health", bffKey, http.StatusOK},
		{"/bff/health", ordersKey, http.StatusUnauthorized},
		{"/orders-api/health", bffKey, http.StatusUnauthorized},
		{"/orders-api/health", "not-a-key", http.StatusUnauthorized},
	} {
		resp := gw.GET(tc.path, "x-api-key", tc.key)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("GET %s with the %s key: got %d, want %d: %s", tc.path, keyName(tc.key, ordersKey, bffKey), resp.StatusCode, tc.want, body)
		}
	}
}

func keyName(k, orders, bff string) string {
	switch k {
	case orders:
		return "orders-api"
	case bff:
		return "bff-api"
	}
	return "unknown"
}

// TestSecurity_XC01_InactiveDeveloperKeysRejected creates a developer, app and
// key through the server's admin API, deactivates the developer, and expects
// the key to be rejected.
func TestSecurity_XC01_InactiveDeveloperKeysRejected(t *testing.T) {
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
		req.Header.Set("Authorization", "Bearer tenant-a")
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

const authFSProject = "auth-sec-project"

type authKeyEnv struct {
	t  *testing.T
	fs *firestore.Client
	gw *gatewayHandle
}

// authStartKeyGateway starts a gateway backed by the Firestore emulator and
// deploys testdata/security/AUTH/flow_key (base path /auth-orders, VerifyAPIKey
// in a Flow and in the PostFlow).
func authStartKeyGateway(t *testing.T) *authKeyEnv {
	t.Helper()
	emulator := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if emulator == "" {
		t.Skip("FIRESTORE_EMULATOR_HOST not set")
	}
	fs, err := firestore.NewClient(context.Background(), authFSProject)
	if err != nil {
		t.Fatalf("firestore client: %v", err)
	}
	t.Cleanup(func() { fs.Close() })
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)
	gw := startGatewayWithOpts(t, "test", []string{
		"FIRESTORE_PROJECT_ID=" + authFSProject,
		"FIRESTORE_EMULATOR_HOST=" + emulator,
	})
	gw.Deploy("testdata/security/AUTH/flow_key/apiproxy", "auth-orders", upstream.URL)
	return &authKeyEnv{t: t, fs: fs, gw: gw}
}

// seed writes a key, an approved app and a product, owned by the project that
// deployed the test route. basePaths nil stores a product with no base_paths
// field.
func (e *authKeyEnv) seed(key, app, product string, basePaths []string) {
	e.t.Helper()
	e.seedFor(e.gw.projectID, key, app, product, basePaths)
}

// seedFor is seed for data owned by project.
func (e *authKeyEnv) seedFor(project, key, app, product string, basePaths []string) {
	e.t.Helper()
	ctx := context.Background()
	prod := map[string]any{"name": product, "project": project}
	if basePaths != nil {
		prod["base_paths"] = basePaths
	}
	docs := map[string]map[string]any{
		"api_keys/" + apigeecompat.HashKey(key): {"app_id": app, "enabled": true},
		"apps/" + app:                           {"name": app, "developer_id": "dev", "status": "approved", "product_ids": []string{product}, "project": project},
		"api_products/" + product:               prod,
	}
	for path, data := range docs {
		if _, err := e.fs.Doc(path).Set(ctx, data); err != nil {
			e.t.Fatalf("seeding %s: %v", path, err)
		}
	}
}

func (e *authKeyEnv) status(path, key string) (int, string) {
	e.t.Helper()
	resp := e.gw.GET(path, "X-Api-Key", key)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestSecurity_KNOWN02_KeyNotMatchedOnRewrittenPath(t *testing.T) {
	e := authStartKeyGateway(t)
	e.seed("auth-k02-orders-key", "auth-k02-orders-app", "auth-k02-orders", []string{"/auth-orders"})
	e.seed("auth-k02-x-key", "auth-k02-x-app", "auth-k02-x", []string{"/x"})

	if code, _ := e.status("/auth-orders/x/y", "auth-k02-x-key"); code != http.StatusUnauthorized {
		t.Errorf("a key whose product is /x was accepted (%d) by the /auth-orders proxy at /auth-orders/x/y: the product is matched against the path after strip_prefix", code)
	}
	if code, body := e.status("/auth-orders/x/y", "auth-k02-orders-key"); code != http.StatusOK {
		t.Errorf("the proxy's own key (product /auth-orders) got %d at /auth-orders/x/y: products are matched against the rewritten path: %s", code, body)
	}
}

// Keys of another project, whose products have empty or / base paths, don't
// work on this project's routes.
func TestSecurity_AUTH01_RootAndEmptyProductsDoNotCoverOtherProxies(t *testing.T) {
	e := authStartKeyGateway(t)
	e.seedFor("other-project", "auth-01-root-key", "auth-01-root-app", "auth-01-root", []string{"/"})
	e.seedFor("other-project", "auth-01-empty-key", "auth-01-empty-app", "auth-01-empty", nil)
	e.seedFor("other-project", "auth-01-emptylist-key", "auth-01-emptylist-app", "auth-01-emptylist", []string{})
	e.seedFor("", "auth-01-unowned-key", "auth-01-unowned-app", "auth-01-unowned", []string{"/"})

	for _, k := range []string{"auth-01-root-key", "auth-01-empty-key", "auth-01-emptylist-key", "auth-01-unowned-key"} {
		if code, _ := e.status("/auth-orders/x", k); code != http.StatusUnauthorized {
			t.Errorf("%s, whose product does not name /auth-orders, was accepted (%d): a product of another project, or of none, unlocks this project's routes", k, code)
		}
	}
}

// A key works on its own project's routes and no other's, even with a
// project-wide product.
func TestSecurity_AUTH01_KeyOfAnotherProjectRejected(t *testing.T) {
	e := authStartKeyGateway(t)
	e.seedFor("other-project", "auth-01-other-key", "auth-01-other-app", "auth-01-other", nil)
	e.setProjectWide("auth-01-other")
	e.seed("auth-01-own-key", "auth-01-own-app", "auth-01-own", nil)
	e.setProjectWide("auth-01-own")
	if code, body := e.status("/auth-orders/x", "auth-01-other-key"); code != http.StatusUnauthorized {
		t.Errorf("another project's key got %d on this project's route: %s", code, body)
	}
	if code, body := e.status("/auth-orders/x", "auth-01-own-key"); code != http.StatusOK {
		t.Errorf("control: this project's own key got %d: %s", code, body)
	}
}

// setProjectWide marks a seeded product project_wide.
func (e *authKeyEnv) setProjectWide(product string) {
	e.t.Helper()
	if _, err := e.fs.Doc("api_products/"+product).Update(context.Background(), []firestore.Update{{Path: "project_wide", Value: true}}); err != nil {
		e.t.Fatalf("setting project_wide on %s: %v", product, err)
	}
}

// A product with a / or empty base path covers nothing, even on its own
// project's routes. project_wide is the explicit way to cover them all.
func TestSecurity_CLI05_RootProductCoversNothing(t *testing.T) {
	e := authStartKeyGateway(t)
	e.seed("cli-05-root-key", "cli-05-root-app", "cli-05-root", []string{"/"})
	e.seed("cli-05-empty-key", "cli-05-empty-app", "cli-05-empty", nil)
	e.seed("cli-05-wide-key", "cli-05-wide-app", "cli-05-wide", nil)
	e.setProjectWide("cli-05-wide")
	for _, k := range []string{"cli-05-root-key", "cli-05-empty-key"} {
		if code, _ := e.status("/auth-orders/x", k); code != http.StatusUnauthorized {
			t.Errorf("%s, whose product doesn't name /auth-orders, was accepted (%d)", k, code)
		}
	}
	if code, body := e.status("/auth-orders/x", "cli-05-wide-key"); code != http.StatusOK {
		t.Errorf("project-wide product of the route's own project got %d: %s", code, body)
	}
}
