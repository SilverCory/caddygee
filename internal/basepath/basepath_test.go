package basepath

import "testing"

func TestSecurity_CLI05_CheckProduct(t *testing.T) {
	for _, c := range []struct {
		paths       []string
		projectWide bool
		ok          bool
	}{
		{[]string{"/orders"}, false, true},
		{[]string{"/orders/v2", "/payments/"}, false, true},
		{nil, true, true},
		{nil, false, false},
		{[]string{}, false, false},
		{[]string{"/"}, false, false},
		{[]string{""}, false, false},
		{[]string{"//"}, false, false},
		{[]string{" / "}, false, false},
		{[]string{"/orders", "/"}, false, false},
		{[]string{"/"}, true, true},
		{[]string{"/orders/*"}, true, false},
		{[]string{"orders"}, false, false},
		{[]string{"/orders/*"}, false, false},
		{[]string{"/orders/../payments"}, false, false},
		{[]string{"/orders//x"}, false, false},
	} {
		if err := CheckProduct(c.paths, c.projectWide); (err == nil) != c.ok {
			t.Errorf("CheckProduct(%q, %v) = %v, want ok=%v", c.paths, c.projectWide, err, c.ok)
		}
	}
}
