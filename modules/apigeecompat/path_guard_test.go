package apigeecompat

import (
	"bufio"
	"net/http"
	"net/http/httptest"
	"strings"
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

func pol2PathsFS(base, path string) *FlowState {
	fs := &FlowState{vars: map[string]interface{}{}}
	p := newRequestPaths(base, path)
	fs.paths = &p
	return fs
}

// FuzzPOL2PathGuardAcceptsOnlyCanonicalPaths: a path reject_ambiguous_path
// accepts is already clean, has no dot segments and is what flow_state reports.
func FuzzPOL2PathGuardAcceptsOnlyCanonicalPaths(f *testing.F) {
	for _, s := range []string{"/orders/items/42", "/orders/../admin", "/orders/%2e%2e/x", "/orders//x", "/a/./b", "/a%2fb", "/a/b/", "/caf%C3%A9", "http://h/a/../b", "/x#/../y", "/a\\b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) {
		r, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET " + target + " HTTP/1.1\r\nHost: h\r\n\r\n")))
		if err != nil || ambiguousPath(r) != nil {
			return
		}
		p := r.URL.Path
		if got := cleanRequestPath(p); got != strings.TrimSuffix(p, "/") && got != p {
			t.Fatalf("accepted %q but its path %q cleans to %q", target, p, got)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." {
				t.Fatalf("accepted %q with a dot segment in %q", target, p)
			}
		}
		if rp := newRequestPaths("", p); rp.path != cleanRequestPath(p) {
			t.Fatalf("flow_state path %q differs from cleaned %q", rp.path, p)
		}
	})
}

// FuzzPOL2RequestPathsSuffix: proxy.pathsuffix is either the whole path or the
// path with exactly the base path removed, never a partial segment.
func FuzzPOL2RequestPathsSuffix(f *testing.F) {
	for _, s := range [][2]string{{"/orders", "/orders/x"}, {"/orders", "/ORDERS/x"}, {"/orders", "/ordersx"}, {"/kiosk", "/Kiosk/a"}, {"/a/b", "/a/b"}} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, base, path string) {
		bp, err := normaliseBasePath(base)
		if err != nil || bp == "" {
			return
		}
		rp := newRequestPaths(bp, path)
		if rp.suffix == rp.path {
			return
		}
		prefix := strings.TrimSuffix(rp.path, rp.suffix)
		if !strings.HasSuffix(rp.path, rp.suffix) || !strings.EqualFold(prefix, bp) {
			t.Fatalf("base %q path %q: suffix %q isn't the path with the base path removed", bp, rp.path, rp.suffix)
		}
		if rp.suffix != "" && rp.suffix[0] != '/' {
			t.Fatalf("base %q path %q: suffix %q starts mid-segment", bp, rp.path, rp.suffix)
		}
	})
}
