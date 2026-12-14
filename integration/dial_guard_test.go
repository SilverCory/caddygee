//go:build integration

package integration_test

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestDialGuard_RealCaddyRefusesInternalUpstreams runs the gateway's Caddy
// binary on a hand-written config, with no fragment policy in front of it. The
// dial guard alone must keep tenant routes off loopback, while the gateway's
// own /deploy route still reaches the deploy server.
func TestDialGuard_RealCaddyRefusesInternalUpstreams(t *testing.T) {
	buildBinaries(t)
	var tenantHits, deployHits atomic.Int64
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tenantHits.Add(1)
		io.WriteString(w, "INTERNAL-SECRET")
	}))
	defer internal.Close()
	deploy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		deployHits.Add(1)
		io.WriteString(w, "deploy-server")
	}))
	defer deploy.Close()
	internalAddr := strings.TrimPrefix(internal.URL, "http://")
	internalPort := internalAddr[strings.LastIndex(internalAddr, ":")+1:]
	deployAddr := strings.TrimPrefix(deploy.URL, "http://")

	for _, mode := range []struct {
		name string
		env  []string
	}{
		{"production", []string{"CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS="}},
		// The test switch still refuses the deploy server's port.
		{"test switch, reserved port", []string{"CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS=1", "DEPLOY_PORT=" + internalPort}},
	} {
		t.Run(mode.name, func(t *testing.T) {
			port := freePort(t)
			cfg := fmt.Sprintf(`{
	admin off
	auto_https off
}
:%s {
	handle /deploy {
		reverse_proxy %s
	}
	@owner path /t/*
	handle @owner {
		route /t/ip/* {
			reverse_proxy %s
		}
		route /t/name/* {
			reverse_proxy localhost:%s
		}
		route /t/mapped/* {
			reverse_proxy [::ffff:127.0.0.1]:%s
		}
		respond 404
	}
}
`, port, deployAddr, internalAddr, internalPort, internalPort)
			dir := t.TempDir()
			path := filepath.Join(dir, "Caddyfile")
			if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(caddyBin, "run", "--config", path, "--adapter", "caddygee")
			cmd.Env = append(append(os.Environ(), "K_SERVICE=", "XDG_CONFIG_HOME="+dir, "XDG_DATA_HOME="+dir), mode.env...)
			log := newTestLog(t, "[caddy] ")
			cmd.Stdout, cmd.Stderr = log, log
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })

			base := "http://127.0.0.1:" + port
			var status int
			for i := 0; i < 100; i++ {
				if resp, err := http.Get(base + "/deploy"); err == nil {
					status = resp.StatusCode
					resp.Body.Close()
					break
				}
				time.Sleep(50 * time.Millisecond)
			}
			if status != http.StatusOK || deployHits.Load() == 0 {
				t.Fatalf("the gateway's /deploy route didn't reach the deploy server: status %d", status)
			}
			before := tenantHits.Load()
			for _, p := range []string{"/t/ip/x", "/t/name/x", "/t/mapped/x"} {
				resp, err := http.Get(base + p)
				if err != nil {
					t.Fatalf("GET %s: %v", p, err)
				}
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusBadGateway || strings.Contains(string(body), "INTERNAL-SECRET") {
					t.Errorf("GET %s: %d %q, want 502 from the dial guard", p, resp.StatusCode, body)
				}
			}
			if n := tenantHits.Load() - before; n != 0 {
				t.Errorf("tenant routes reached the internal server %d times", n)
			}
		})
	}
}
