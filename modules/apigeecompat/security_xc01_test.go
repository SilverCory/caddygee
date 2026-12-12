package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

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

// --- XC-01 -----------------------------------------------------------------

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
