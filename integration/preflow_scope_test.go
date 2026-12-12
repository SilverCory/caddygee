//go:build integration

package integration_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"cloud.google.com/go/firestore"

	"caddygee/modules/apigeecompat"
)

// TestPreFlowVerifyAPIKeyScopedToProxy deploys three proxies to one gateway:
// orders and payments each check an API key in PreFlow, public checks nothing.
// Each PreFlow must run before its proxy's flows, and only for requests under
// that proxy's base path.
func TestPreFlowVerifyAPIKeyScopedToProxy(t *testing.T) {
	emulator := os.Getenv("FIRESTORE_EMULATOR_HOST")
	if emulator == "" {
		t.Skip("FIRESTORE_EMULATOR_HOST not set")
	}

	ctx := context.Background()
	fs, err := firestore.NewClient(ctx, "test-project")
	if err != nil {
		t.Fatalf("firestore client: %v", err)
	}
	defer fs.Close()

	seed := func(key, app, product, basePath string) {
		t.Helper()
		docs := map[string]map[string]any{
			"api_keys/" + apigeecompat.HashKey(key): {"app_id": app, "enabled": true},
			"apps/" + app:                           {"name": app, "developer_id": "dev", "status": "approved", "product_ids": []string{product}, "project": "test-project"},
			"api_products/" + product:               {"name": product, "base_paths": []string{basePath}, "project": "test-project"},
		}
		for path, data := range docs {
			if _, err := fs.Doc(path).Set(ctx, data); err != nil {
				t.Fatalf("seeding %s: %v", path, err)
			}
		}
	}
	seed("orders-key", "orders-app", "orders-product", "/orders")
	seed("payments-key", "payments-app", "payments-product", "/payments")

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	gw := startGatewayWithOpts(t, "test", []string{
		"FIRESTORE_PROJECT_ID=test-project",
		"FIRESTORE_EMULATOR_HOST=" + emulator,
	})
	for _, p := range []string{"orders", "payments", "public"} {
		gw.Deploy("testdata/integration/preflow_scope/"+p+"/apiproxy", p, upstream.URL)
	}

	tests := []struct {
		name, path, key string
		want            int
	}{
		{"orders key on orders", "/orders/x", "orders-key", http.StatusOK},
		{"payments key on payments", "/payments/x", "payments-key", http.StatusOK},
		{"no key on public", "/public/x", "", http.StatusOK},
		{"no key on orders", "/orders/x", "", http.StatusUnauthorized},
		{"payments key on orders", "/orders/x", "payments-key", http.StatusUnauthorized},
		{"unknown key on payments", "/payments/x", "nonsense", http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var headers []string
			if tt.key != "" {
				headers = []string{"X-Api-Key", tt.key}
			}
			resp := gw.GET(tt.path, headers...)
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tt.want {
				t.Errorf("GET %s: got %d, want %d: %s", tt.path, resp.StatusCode, tt.want, body)
			}
		})
	}
}
