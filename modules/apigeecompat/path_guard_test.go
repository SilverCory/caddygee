package apigeecompat

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestSecurity_SYS06_RejectAmbiguousPath(t *testing.T) {
	cases := []struct {
		target string
		reject bool
	}{
		{"/orders/list", false},
		{"/orders/list/", false},
		{"/", false},
		{"/orders/list?next=/a/../b%2f", false},
		{"/orders/a%20b", false},
		{"/orders/%6cist", false},
		{"/orders/caf%C3%A9", false},
		{"/orders/list;x=1", false},
		{"/orders/%252e%252e/payments", false},
		{"http://gateway.example.com/orders/list", false},

		{"/orders/..%2fpayments/charge", true},
		{"/orders/..%2Fpayments/charge", true},
		{"/orders%2flist", true},
		{"/orders/%2e%2e/payments/charge", true},
		{"/orders/%2E%2E/payments/charge", true},
		{"/orders/.%2e/payments", true},
		{"/orders/..%5cpayments/charge", true},
		{"/orders/..%5Cpayments/charge", true},
		{`/orders/..\payments/charge`, true},
		{"/orders/../payments/charge", true},
		{"/orders/x/../list", true},
		{"/orders/./list", true},
		{"/orders/.", true},
		{"/orders/..", true},
		{"//orders/list", true},
		{"/orders//list", true},
		{"/orders/list%00", true},
		{"/orders/list%0a", true},
		{"http://gateway.example.com/orders/..%2fpayments", true},
	}
	for _, c := range cases {
		t.Run(c.target, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, c.target, nil)
			next := caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })
			err := RejectAmbiguousPath{}.ServeHTTP(httptest.NewRecorder(), r, next)
			if !c.reject {
				if err != nil {
					t.Errorf("legitimate path %q rejected: %v", c.target, err)
				}
				return
			}
			var he caddyhttp.HandlerError
			if err == nil {
				t.Fatalf("ambiguous path %q was passed on", c.target)
			}
			if !asHandlerError(err, &he) || he.StatusCode != http.StatusBadRequest {
				t.Errorf("ambiguous path %q: got %v, want a 400 handler error", c.target, err)
			}
		})
	}
}

func asHandlerError(err error, he *caddyhttp.HandlerError) bool {
	h, ok := err.(caddyhttp.HandlerError)
	if ok {
		*he = h
	}
	return ok
}
