package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

// FuzzAPIKeyProductMatching: a product only covers requests at or under one of
// its non-root base paths, on a segment boundary.
func FuzzAPIKeyProductMatching(f *testing.F) {
	seeds := [][2]string{
		{"/orders", "/orders"}, {"/orders", "/orders/x"}, {"/orders", "/ordersx"},
		{"/orders/", "/orders"}, {"/", "/payments"}, {"", "/payments"},
		{"/x", "/x/y"}, {"/orders/v2", "/orders"}, {"/a,/b", "/b/c"}, {"/ORDERS", "/orders"},
		{"/orders", "/orders/../payments"}, {"/orders", "//orders"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, basePathsCSV, path string) {
		var bps []string
		if basePathsCSV != "" {
			bps = strings.Split(basePathsCSV, ",")
		}
		v := &VerifyAPIKey{productCache: newTTLCache[productDoc](time.Minute)}
		v.productCache.Set("p", &productDoc{Name: "p", BasePaths: bps})
		prod, _, err := v.findMatchingProduct(context.Background(), []string{"p"}, path)
		if err != nil || prod == nil {
			return
		}
		for _, bp := range bps {
			bp = strings.TrimSuffix(bp, "/")
			if bp != "" && (path == bp || strings.HasPrefix(path, bp+"/")) {
				return
			}
		}
		t.Errorf("product with base_paths %q covered path %q: not at or under a non-root base path on a segment boundary", bps, path)
	})
}

func TestSecurity_AUTH12_APIKeyHeaderMustBeSingle(t *testing.T) {
	v := authAPIKeyVerifier(t)
	v.keyCache.Set(hashKey("good"), &apiKeyDoc{AppID: "app", Enabled: true})
	v.appCache.Set("app", &appDoc{Name: "app", Status: "approved", ProductIDs: []string{"p"}})
	v.productCache.Set("p", &productDoc{Name: "p", BasePaths: []string{"/x"}})

	if code, seen := authAPIKeyCall(v, "good"); code != http.StatusOK || len(seen) != 1 {
		t.Fatalf("single valid key: got %d, upstream saw %q", code, seen)
	}
	if code, seen := authAPIKeyCall(v, "good", "forged"); code != http.StatusUnauthorized || seen != nil {
		t.Errorf("two key values: got %d (upstream saw %q), want 401", code, seen)
	}
}

// auth2Probe provisions a verify_api_key inside a real Caddy config, so the
// test can inspect the caches each instance gets.
type auth2Probe struct {
	BasePath string `json:"base_path"`
	inner    *VerifyAPIKey
}

var (
	auth2ProbesMu sync.Mutex
	auth2Probes   []*VerifyAPIKey
)

func init() { caddy.RegisterModule(auth2Probe{}) }

func (auth2Probe) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.auth2_vak_probe", New: func() caddy.Module { return new(auth2Probe) }}
}

func (p *auth2Probe) Provision(ctx caddy.Context) error {
	p.inner = &VerifyAPIKey{BasePath: p.BasePath}
	if err := p.inner.Provision(ctx); err != nil {
		return err
	}
	auth2ProbesMu.Lock()
	auth2Probes = append(auth2Probes, p.inner)
	auth2ProbesMu.Unlock()
	return nil
}

func (p *auth2Probe) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	return p.inner.ServeHTTP(w, r, next)
}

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

func TestSecurity_CLI05_ProductBasePathScopedToItsProxy(t *testing.T) {
	for _, c := range []struct {
		paths []string
		proxy string
		want  bool
	}{
		{[]string{"/"}, "/", false},
		{nil, "/orders", false},
		{[]string{""}, "/orders", false},
		{[]string{"//"}, "/orders", false},
		{[]string{"/orders/"}, "/orders", true},
		{[]string{"/orders"}, "/orders", true},
		{[]string{"/"}, "/payments", false},
		{[]string{"/"}, "/admin/x", false},
		{[]string{"/orders"}, "/orders/admin", false},
	} {
		if got := productCovers(c.paths, c.proxy); got != c.want {
			t.Errorf("product base_paths %v covering proxy base path %q = %v, want %v (a key for one proxy must not work on another)", c.paths, c.proxy, got, c.want)
		}
	}
}

func TestSecurity_CLI05_ProjectWideProductBoundToItsProject(t *testing.T) {
	v := &VerifyAPIKey{productCache: newTTLCache[productDoc](time.Minute)}
	v.productCache.Set("all", &productDoc{Name: "all", Project: "proj-a", ProjectWide: true})
	v.productCache.Set("root", &productDoc{Name: "root", Project: "proj-a", BasePaths: []string{"/"}})
	v.productCache.Set("orders", &productDoc{Name: "orders", Project: "proj-a", BasePaths: []string{"/orders"}})
	for _, c := range []struct {
		ids     []string
		project string
		path    string
		want    string
	}{
		{[]string{"all"}, "proj-a", "/payments", "all"},
		{[]string{"all"}, "proj-a", "/", "all"},
		{[]string{"all"}, "proj-b", "/payments", ""},
		{[]string{"all"}, "", "/payments", ""},
		{[]string{"root"}, "proj-a", "/payments", ""},
		{[]string{"root"}, "proj-a", "/", ""},
		{[]string{"orders"}, "proj-a", "/orders", "orders"},
		{[]string{"orders"}, "proj-a", "/orders/admin", ""},
		{[]string{"orders"}, "proj-b", "/orders", ""},
	} {
		_, id, err := v.findProductFor(context.Background(), c.project, c.ids, c.path)
		if err != nil {
			t.Fatal(err)
		}
		if id != c.want {
			t.Errorf("products %v, route project %q, proxy %q: matched %q, want %q", c.ids, c.project, c.path, id, c.want)
		}
	}
}

func authAPIKeyVerifier(t *testing.T) *VerifyAPIKey {
	t.Helper()
	return &VerifyAPIKey{APIKeyRef: "request.header.x-api-key", PolicyName: "K", Collection: "api_keys", BasePath: "/x",
		logger: zap.NewNop(), fsClient: polDeadFirestore(t),
		keyCache: newTTLCache[apiKeyDoc](time.Minute), appCache: newTTLCache[appDoc](time.Minute),
		devCache: newTTLCache[developerDoc](time.Minute), productCache: newTTLCache[productDoc](time.Minute)}
}

func authAPIKeyCall(v *VerifyAPIKey, keys ...string) (int, []string) {
	r := httptest.NewRequest(http.MethodGet, "/x/y", nil)
	for _, k := range keys {
		r.Header.Add("X-Api-Key", k)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	r = r.WithContext(context.WithValue(ctx, flowStateKey, &FlowState{vars: map[string]interface{}{}}))
	w := httptest.NewRecorder()
	var seen []string
	_ = v.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		seen = r.Header.Values("X-Api-Key")
		return nil
	}))
	return w.Code, seen
}

func TestSecurity_XC01_DeveloperStatusEnforced(t *testing.T) {
	cases := []struct {
		name string
		dev  *developerDoc
		want int
	}{
		{"active developer", &developerDoc{Status: "active", Project: "p1"}, http.StatusOK},
		{"inactive developer", &developerDoc{Status: "inactive", Project: "p1"}, http.StatusUnauthorized},
		{"developer without status", &developerDoc{Project: "p1"}, http.StatusUnauthorized},
		{"no developer document", nil, http.StatusOK},
		{"another project's inactive developer", &developerDoc{Status: "inactive", Project: "p2"}, http.StatusOK},
	}
	for _, c := range cases {
		v := authAPIKeyVerifier(t)
		v.keyCache.Set(hashKey("good"), &apiKeyDoc{AppID: "app", Enabled: true})
		v.appCache.Set("app", &appDoc{Name: "app", Status: "approved", DeveloperID: "dev", Project: "p1", ProductIDs: []string{"p"}})
		v.productCache.Set("p", &productDoc{Name: "p", BasePaths: []string{"/x"}, Project: "p1"})
		v.devCache.Set("dev", c.dev)
		if got, _ := authAPIKeyCall(v, "good"); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}

	// A Firestore error on the developer lookup rejects the key.
	v := authAPIKeyVerifier(t)
	v.keyCache.Set(hashKey("good"), &apiKeyDoc{AppID: "app", Enabled: true})
	v.appCache.Set("app", &appDoc{Name: "app", Status: "approved", DeveloperID: "dev", Project: "p1", ProductIDs: []string{"p"}})
	v.productCache.Set("p", &productDoc{Name: "p", BasePaths: []string{"/x"}, Project: "p1"})
	if got, _ := authAPIKeyCall(v, "good"); got != http.StatusUnauthorized {
		t.Errorf("developer lookup failing: got %d, want 401", got)
	}
}

func TestProductCovers(t *testing.T) {
	tests := []struct {
		name      string
		basePaths []string
		path      string
		want      bool
	}{
		{"no base paths covers nothing", nil, "/anything", false},
		{"root covers nothing", []string{"/"}, "/orders", false},
		{"root proxy not covered by root product", []string{"/"}, "/", false},
		{"exact match", []string{"/orders"}, "/orders", true},
		{"nested proxy is a different proxy", []string{"/orders"}, "/orders/v2", false},
		{"trailing slash on base path", []string{"/orders/"}, "/orders", true},
		{"segment boundary", []string{"/orders"}, "/ordersx", false},
		{"narrower product", []string{"/orders/v2"}, "/orders", false},
		{"other proxy", []string{"/orders"}, "/payments", false},
		{"second base path", []string{"/a", "/b"}, "/b", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := productCovers(tt.basePaths, tt.path); got != tt.want {
				t.Errorf("productCovers(%q, %q) = %v, want %v", tt.basePaths, tt.path, got, tt.want)
			}
		})
	}
}

func TestProductPath(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	if got := (&VerifyAPIKey{BasePath: "/orders"}).productPath(r); got != "/orders" {
		t.Errorf("with base_path: got %q, want /orders", got)
	}
	if got := (&VerifyAPIKey{}).productPath(r); got != "" {
		t.Errorf("without base_path: got %q, want \"\" (the request path is never used)", got)
	}
}

// rewritten returns a request served at served after the client sent sent.
func rewritten(sent, served string) *http.Request {
	orig := httptest.NewRequest(http.MethodGet, sent, nil)
	r := httptest.NewRequest(http.MethodGet, served, nil)
	return r.WithContext(context.WithValue(r.Context(), caddyhttp.OriginalRequestCtxKey, *orig))
}

// A rewrite must not let a key for one proxy into another, whichever of the
// sent or served paths happens to fall under the key's product.
func TestRewriteCannotWidenProductAccess(t *testing.T) {
	tests := []struct {
		name         string
		route        string
		sent, served string
		product      string
	}{
		{"client-sent path under the product", "/orders", "/admin/x", "/orders/x", "/admin"},
		{"stripped path under the product", "/orders", "/orders/x/y", "/x/y", "/x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := &VerifyAPIKey{BasePath: tt.route}
			if productCovers([]string{tt.product}, v.productPath(rewritten(tt.sent, tt.served))) {
				t.Errorf("a %s key was accepted by the %s proxy for a request sent to %s and served at %s",
					tt.product, tt.route, tt.sent, tt.served)
			}
		})
	}
}
