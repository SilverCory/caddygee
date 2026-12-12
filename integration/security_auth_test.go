//go:build integration

package integration_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"cloud.google.com/go/firestore"

	"caddygee/internal/securitytest"
	"caddygee/modules/apigeecompat"
)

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

func TestSecurity_AUTH10_RevokedKeyStopsWorkingWithinAMinute(t *testing.T) {
	securitytest.Open(t, "AUTH-10")
	e := authStartKeyGateway(t)
	e.seed("auth-10-key", "auth-10-app", "auth-10-orders", []string{"/auth-orders", "/x"}) // /x: master matches the stripped path (KNOWN-02)
	if code, body := e.status("/auth-orders/x", "auth-10-key"); code != http.StatusOK {
		t.Fatalf("control: key before revocation got %d: %s", code, body)
	}
	if _, err := e.fs.Doc("api_keys/"+apigeecompat.HashKey("auth-10-key")).Set(context.Background(),
		map[string]any{"app_id": "auth-10-app", "enabled": false}); err != nil {
		t.Fatalf("revoking: %v", err)
	}
	revoked := time.Now()
	deadline := revoked.Add(65 * time.Second)
	for time.Now().Before(deadline) {
		if code, _ := e.status("/auth-orders/x", "auth-10-key"); code == http.StatusUnauthorized {
			return
		}
		time.Sleep(2 * time.Second)
	}
	t.Errorf("a disabled key was still accepted %v after revocation: leaked keys keep working for the full 5-minute cache TTL", time.Since(revoked).Round(time.Second))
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
