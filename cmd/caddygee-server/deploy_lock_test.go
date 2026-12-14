package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sys2NoDNS makes every host name lookup in this process fail at once, so the
// upstream policy takes its lookup-error path without touching the network.
func sys2NoDNS(t testing.TB) {
	t.Helper()
	orig := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("sys2: DNS disabled in this test")
	}}
	t.Cleanup(func() { net.DefaultResolver = orig })
}

// sys2CountValidations returns a caddy wrapper that counts `caddy validate`
// and `caddy adapt --validate` runs, and the file it counts them in.
func sys2CountValidations(t *testing.T) (bin, counter string) {
	t.Helper()
	real, _ := srvBinaries(t)
	dir := t.TempDir()
	counter = filepath.Join(dir, "count")
	bin = filepath.Join(dir, "caddy")
	script := "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in validate|--validate) echo x >> " + counter + ";; esac; done\nexec " + real + " \"$@\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, counter
}

// sys2DeployWithStaleFragment stores n loadable fragments and one that the
// current release can't load, then deploys one more fragment and returns
// how many times the deploy ran caddy's validation.
func sys2DeployWithStaleFragment(t *testing.T, n int) int {
	t.Helper()
	sys2NoDNS(t)
	h := newSrvHarness(t)
	bin, counter := sys2CountValidations(t)
	h.s.caddyBin = bin
	for i := 0; i < n; i++ {
		h.gcs.put("bucket", fmt.Sprintf("tenant-%02d/svc.caddyfile", i), fmt.Sprintf("route /svc%d/* {\n\trespond ok\n}", i))
	}
	// Deployed before AUTH-02 made base_path required; it no longer provisions.
	h.gcs.put("bucket", "tenant-old/legacy.caddyfile", "route /legacy/* {\n\tverify_api_key {\n\t\tapi_key_ref request.header.x-api-key\n\t}\n\trespond ok\n}")
	if rec := h.deploy("tenant-new", "svc", "route /new/* {\n\trespond ok\n}"); rec.Code != http.StatusOK {
		t.Fatalf("deploy with %d stored fragments: %d %s", n, rec.Code, rec.Body)
	}
	b, _ := os.ReadFile(counter)
	return strings.Count(string(b), "x")
}

func TestDeployWorkUnderLockDoesNotGrowWithBucket(t *testing.T) {
	small := sys2DeployWithStaleFragment(t, 4)
	large := sys2DeployWithStaleFragment(t, 24)
	t.Logf("caddy validations per deploy: %d with 5 stored fragments, %d with 25", small, large)
	if large-small > 6 {
		t.Errorf("one stale fragment makes every deploy validate the config once per stored fragment (%d runs with 5 fragments, %d with 25) while holding the %s deploy lock; with a few hundred fragments a deploy outlives the lock", small, large, deployLockTTL)
	}
}
