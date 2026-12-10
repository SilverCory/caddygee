package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestProductCovers(t *testing.T) {
	tests := []struct {
		name      string
		basePaths []string
		paths     []string
		want      bool
	}{
		{"no base paths covers everything", nil, []string{"/anything"}, true},
		{"root covers everything", []string{"/"}, []string{"/health"}, true},
		{"exact match", []string{"/ola"}, []string{"/ola"}, true},
		{"under base path", []string{"/ola"}, []string{"/ola/health"}, true},
		{"trailing slash on base path", []string{"/ola/"}, []string{"/ola/health"}, true},
		{"segment boundary", []string{"/ola"}, []string{"/olaf/health"}, false},
		{"other route", []string{"/ola"}, []string{"/health", "/bff/health"}, false},
		{"original path matches after strip", []string{"/ola"}, []string{"/health", "/ola/health"}, true},
		{"rewritten path still matches", []string{"/v1"}, []string{"/v1/x", "/ola/v1/x"}, true},
		{"second base path", []string{"/a", "/b"}, []string{"/b/x"}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := productCovers(tt.basePaths, tt.paths); got != tt.want {
				t.Errorf("productCovers(%q, %q) = %v, want %v", tt.basePaths, tt.paths, got, tt.want)
			}
		})
	}
}

func TestRequestPaths(t *testing.T) {
	orig := httptest.NewRequest(http.MethodGet, "/ola/health", nil)
	r := httptest.NewRequest(http.MethodGet, "/health", nil)
	r = r.WithContext(context.WithValue(r.Context(), caddyhttp.OriginalRequestCtxKey, *orig))

	if got, want := requestPaths(r), []string{"/health", "/ola/health"}; !slices.Equal(got, want) {
		t.Errorf("requestPaths = %q, want %q", got, want)
	}

	plain := httptest.NewRequest(http.MethodGet, "/x", nil)
	if got, want := requestPaths(plain), []string{"/x"}; !slices.Equal(got, want) {
		t.Errorf("requestPaths without original = %q, want %q", got, want)
	}
}
