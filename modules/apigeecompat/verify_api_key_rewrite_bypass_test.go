package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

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
