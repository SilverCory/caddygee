//go:build integration

package integration_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestPolicy_VerifyGoogleIDToken verifies that a transpiled VerifyGoogleIDToken
// policy enforces its email allowlist. Under CADDYGEE_BYPASS_IDTOKEN=1 the
// bearer token value stands in for the caller's email claim.
func TestPolicy_VerifyGoogleIDToken(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	gw := startGateway(t, "test")
	gw.Deploy("testdata/integration/verify_google_idtoken/apiproxy", "verify-google-idtoken", upstream.URL)

	cases := []struct {
		name    string
		headers []string
		want    int
	}{
		{"allowed email", []string{"Authorization", "Bearer allowed@example.com"}, http.StatusOK},
		{"second allowed email", []string{"Authorization", "Bearer other-allowed@example.com"}, http.StatusOK},
		{"email not in allowlist", []string{"Authorization", "Bearer stranger@example.com"}, http.StatusForbidden},
		{"no token", nil, http.StatusUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := gw.GET("/test/verify-google-idtoken/", tc.headers...)
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Errorf("expected %d, got %d", tc.want, resp.StatusCode)
			}
		})
	}
}
