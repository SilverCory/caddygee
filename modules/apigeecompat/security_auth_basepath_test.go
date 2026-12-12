package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"

	"caddygee/internal/securitytest"
)

// A verify_api_key with no base_path must not fall back to the (possibly
// rewritten) request path: it fails closed.
func TestSecurity_AUTH02_MissingBasePathFailsClosed(t *testing.T) {
	t.Setenv("FIRESTORE_EMULATOR_HOST", "127.0.0.1:1") // lookups below are served from the caches
	fs, err := firestore.NewClient(context.Background(), "auth-unused")
	if err != nil {
		t.Fatalf("firestore client: %v", err)
	}
	defer fs.Close()

	v := &VerifyAPIKey{APIKeyRef: "request.header.x-api-key", PolicyName: "K", Collection: "api_keys", logger: zap.NewNop(), fsClient: fs,
		keyCache: newTTLCache[apiKeyDoc](time.Minute), appCache: newTTLCache[appDoc](time.Minute), productCache: newTTLCache[productDoc](time.Minute)}
	v.keyCache.Set(hashKey("x-key"), &apiKeyDoc{AppID: "x-app", Enabled: true})
	v.appCache.Set("x-app", &appDoc{Name: "x-app", Status: "approved", ProductIDs: []string{"x"}})
	v.productCache.Set("x", &productDoc{Name: "x", BasePaths: []string{"/x"}})

	// The client sent /orders/x/y; uri strip_prefix /orders left /x/y.
	r := httptest.NewRequest(http.MethodGet, "/x/y", nil)
	r.Header.Set("X-Api-Key", "x-key")
	r = r.WithContext(context.WithValue(r.Context(), flowStateKey, &FlowState{vars: map[string]interface{}{}}))
	w := httptest.NewRecorder()
	nextRan := false
	_ = v.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		nextRan = true
		return nil
	}))
	if nextRan {
		t.Error("verify_api_key without base_path accepted a /x key on a request rewritten to /x/y: it falls back to the rewritten request path, so K-2 is still open for any route that omits base_path")
	}
}

// FuzzProductCovers: a product covers a proxy base path only at or under one
// of its non-root base paths, on a segment boundary.
func FuzzProductCovers(f *testing.F) {
	securitytest.Open(f, "CLI-05") // / and empty base paths cover every path
	for _, s := range [][2]string{
		{"/orders", "/orders"}, {"/orders", "/orders/v2"}, {"/orders", "/ordersx"}, {"/orders/", "/orders"},
		{"/", "/payments"}, {"", "/payments"}, {"/a,/b", "/b"}, {"/orders/v2", "/orders"}, {"//", "/x"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, csv, path string) {
		var bps []string
		if csv != "" {
			bps = strings.Split(csv, ",")
		}
		if !productCovers(bps, path) {
			return
		}
		for _, bp := range bps {
			bp = strings.TrimRight(bp, "/")
			if bp != "" && (path == bp || strings.HasPrefix(path, bp+"/")) {
				return
			}
		}
		t.Errorf("base_paths %q covered %q: not under a non-root base path on a segment boundary", bps, path)
	})
}
