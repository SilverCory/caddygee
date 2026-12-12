package apigeecompat

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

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
