package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// A route rewrites /admin/... to /ola/... before verify_api_key runs. The
// caller's product is based at /admin only, so the key must not be accepted
// for the rewritten target /ola/..., which is the path actually being served.
//
// This test asserts the secure behaviour and currently FAILS: productCovers
// accepts a product if the path the client sent matches, even when the path
// being served (after the rewrite) is outside the product.
func TestRewriteCannotWidenProductAccess(t *testing.T) {
	sent := httptest.NewRequest(http.MethodGet, "/admin/x", nil)
	served := httptest.NewRequest(http.MethodGet, "/ola/x", nil)
	served = served.WithContext(context.WithValue(served.Context(), caddyhttp.OriginalRequestCtxKey, *sent))

	productBasePaths := []string{"/admin"}

	if productCovers(productBasePaths, requestPaths(served)) {
		t.Errorf("product with base_paths %q covers a request served at %q only because the client sent %q",
			productBasePaths, served.URL.Path, sent.URL.Path)
	}
}
