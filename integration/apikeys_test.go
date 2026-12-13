//go:build integration

package integration_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"cloud.google.com/go/firestore"

	"caddygee/internal/apikeys"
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
