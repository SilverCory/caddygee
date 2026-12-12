//go:build integration

package integration_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// A PreFlow step conditioned on proxy.pathsuffix must see the path after the
// base path, as in Apigee, so a guard on /admin/** blocks /<base>/admin/....
func TestSecurity_POL01_PreFlowPathSuffixExcludesBasePath(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "backend saw "+r.URL.Path)
	}))
	defer upstream.Close()

	gw := startGateway(t, "test")
	gw.Deploy("testdata/security/POL/preflow_pathsuffix/apiproxy", "pol01", upstream.URL)

	for _, p := range []string{"/pol01/v1/admin/users", "/pol01/v1//admin/users"} {
		resp := gw.GET(p)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		// The // variant is rejected earlier, by the ambiguous-path guard (SYS-06).
		if resp.StatusCode != http.StatusForbidden && resp.StatusCode != http.StatusBadRequest {
			t.Errorf("GET %s: got %d %q; the PreFlow RaiseFault on proxy.pathsuffix MatchesPath \"/admin/**\" did not run", p, resp.StatusCode, body)
		}
	}
	resp := gw.GET("/pol01/v1/items")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /pol01/v1/items: got %d, want 200 (guard must not over-apply)", resp.StatusCode)
	}
}
