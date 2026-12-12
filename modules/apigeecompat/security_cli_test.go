package apigeecompat

import (
	"context"
	"testing"
	"time"
)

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
