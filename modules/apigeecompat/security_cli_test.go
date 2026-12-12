package apigeecompat

import (
	"testing"

	"caddygee/internal/securitytest"
)

func TestSecurity_CLI05_ProductBasePathScopedToItsProxy(t *testing.T) {
	securitytest.Open(t, "CLI-05")
	for _, c := range []struct {
		paths []string
		proxy string
		want  bool
	}{
		{[]string{"/"}, "/", true},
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
