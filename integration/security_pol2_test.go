//go:build integration

package integration_test

import (
	"io"
	"net/http"
	"testing"
	"time"

	"caddygee/internal/securitytest"
)

// A handler error makes Caddy's own error logger record the request, with
// every header and the full query string. Credentials must not reach the log
// that way either (SYS-01).
func TestSecurity_POL21_ErrorLogHasNoClientCredentials(t *testing.T) {
	securitytest.Open(t, "POL-21")
	gw := startGateway(t, "test")
	closed := freePort(t)
	gw.DeployFragment("pol21", `	@pol21 path /pol21 /pol21/*
	route @pol21 {
		reverse_proxy 127.0.0.1:`+closed+`
	}`)

	secrets := []string{"pol21-header-key", "pol21-query-key", "pol21-debug-token"}
	var seen []<-chan string
	for _, s := range secrets {
		seen = append(seen, gw.caddyLog.Watch(s))
	}
	resp := gw.GET("/pol21/orders?apikey=pol21-query-key",
		"X-Api-Key", "pol21-header-key",
		"X-Apigee-Debug", "pol21-debug-token")
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("control: want 502 from a closed upstream, got %d", resp.StatusCode)
	}

	deadline := time.After(2 * time.Second)
	for i, ch := range seen {
		select {
		case line := <-ch:
			t.Errorf("gateway log records the client's %s: %s", secrets[i], line)
		case <-deadline:
			return
		}
	}
}

// client.ip must be the address the trusted proxy saw, not a value the client
// put at the front of X-Forwarded-For.
func TestSecurity_POL28_ClientIPNotTakenFromClientXFF(t *testing.T) {
	securitytest.Open(t, "POL-28")
	gw := startGatewayWithOpts(t, "test", []string{"TRUSTED_PROXIES=127.0.0.1/32 ::1/128"})
	gw.DeployFragment("pol29", `	@pol29 path /pol29 /pol29/*
	route @pol29 {
		flow_state {
			base_path /pol29
		}
		when "not (client.ip = \"203.0.113.7\")" {
			raise_fault {
				status_code 403
			}
		}
		respond "allowed" 200
	}`)

	resp := gw.GET("/pol29/admin")
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("control: request without X-Forwarded-For got %d, want 403", resp.StatusCode)
	}
	// What a load balancer forwards when the client sent X-Forwarded-For: 203.0.113.7.
	resp = gw.GET("/pol29/admin", "X-Forwarded-For", "203.0.113.7, 198.51.100.9")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("client-supplied X-Forwarded-For 203.0.113.7 passed a client.ip allowlist: %d %q", resp.StatusCode, body)
	}
}
