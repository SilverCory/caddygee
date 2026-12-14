package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
)

func routesFragment(n int, body string) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "route /r%d/* {\n%s\n}\n", i, fmt.Sprintf(body, i))
	}
	return b.String()
}

func TestFragmentLimits(t *testing.T) {
	caddyBin, _ := srvBinaries(t)
	s := &deployServer{caddyBin: caddyBin, listenAddr: ":8080"}
	headers := strings.Repeat("\theader X-A b\n", maxFragmentTokens/3)
	for _, tc := range []struct {
		name, fragment, wantErr string
	}{
		{"routes at the limit", routesFragment(maxFragmentRoutes, "\trespond ok %d"), ""},
		{"too many routes", routesFragment(maxFragmentRoutes+1, "\trespond ok %d"), "routes; the limit is"},
		{"upstreams at the limit", routesFragment(maxFragmentUpstreams, "\treverse_proxy https://h%d.example.com"), ""},
		{"too many upstreams in routes", routesFragment(maxFragmentUpstreams+1, "\treverse_proxy https://h%d.example.com"), "upstreams; the limit is"},
		{"too many upstreams in one directive", "route /r/* {\n\treverse_proxy" + strings.Repeat(" https://h.example.com", maxFragmentUpstreams+1) + "\n}", "upstreams; the limit is"},
		{"too many service callouts", routesFragment(maxFragmentUpstreams+1, "\tservice_callout {\n\t\ttarget_url https://c%d.example.com/\n\t\tresponse_var r\n\t}"), "upstreams; the limit is"},
		{"too many tokens", "route /r/* {\n" + headers + headers + "\trespond ok\n}", "tokens; the limit is"},
		{"too large", "route /r/* {\n\trespond `" + strings.Repeat("x", maxFragmentBytes) + "`\n}", "larger than"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := s.checkFragment(tc.fragment)
			if tc.wantErr == "" {
				if err != nil {
					t.Errorf("fragment within the limits refused: %v", err)
				}
				return
			}
			if err == nil || !isPolicyErr(err) || !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("got %v, want a policy rejection containing %q", err, tc.wantErr)
			}
		})
	}
}

// A fragment written to the bucket directly isn't limited by /deploy's body
// size, so the limits apply when stored fragments are checked too.
func TestStoredFragmentOverLimitsNotServed(t *testing.T) {
	h := newSrvHarness(t)
	h.gcs.put("bucket", "tenant-a/orders.caddyfile", "route /orders/* {\n\trespond ok\n}")
	h.gcs.put("bucket", "tenant-b/huge.caddyfile", routesFragment(maxFragmentRoutes+1, "\trespond ok %d"))
	if err := h.s.buildAndWriteCaddyfile(context.Background()); err != nil {
		t.Fatal(err)
	}
	cf, _ := os.ReadFile(h.s.caddyfilePath)
	if !strings.Contains(string(cf), "vars caddygee_project tenant-a") {
		t.Errorf("the fragment within the limits isn't served:\n%s", cf)
	}
	if strings.Contains(string(cf), "tenant-b") {
		t.Errorf("a stored fragment over the route limit is served")
	}
}
