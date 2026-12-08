//go:build integration

package integration_test

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const syncedFragment = `route /synced {
	respond "synced" 200
}`

// bodyOf GETs path and returns the response body ("" on any non-200).
func bodyOf(gw *gatewayHandle, path string) string {
	resp := gw.GET(path)
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	return string(b)
}

func waitForBody(t *testing.T, gw *gatewayHandle, path, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if bodyOf(gw, path) == want {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("GET %s: body never became %q (last %q)", path, want, bodyOf(gw, path))
}

func deleteFragment(t *testing.T, gw *gatewayHandle, serviceName string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodDelete, "http://localhost:"+gw.deployPort+"/deploy", nil)
	req.Header.Set("Authorization", "Bearer "+gw.projectID)
	req.Header.Set("X-Service-Name", serviceName)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE /deploy: %v", err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

// An empty bucket must still produce a config that routes /deploy, otherwise
// a new gateway can never receive its first fragment through the load balancer.
func TestColdStart_EmptyBucketKeepsDeployRoute(t *testing.T) {
	gw := startGateway(t, "test")

	caddyfile, err := os.ReadFile(filepath.Join(gw.workDir, "Caddyfile"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(caddyfile), "handle /deploy") {
		t.Fatalf("cold-start Caddyfile has no /deploy route:\n%s", caddyfile)
	}
}

// A fragment written to GCS by another instance is picked up, and its removal
// is too, without a /deploy on this instance.
func TestSync_PicksUpChangesFromOtherInstances(t *testing.T) {
	gw := startGatewayWithOpts(t, "test", []string{"CONFIG_SYNC_INTERVAL=200ms"})

	gw.gcs.Put(gw.bucket, gw.projectID+"/synced.caddyfile", syncedFragment)
	waitForBody(t, gw, "/synced", "synced", 10*time.Second)

	gw.gcs.Delete(gw.bucket, gw.projectID+"/synced.caddyfile")
	waitForBody(t, gw, "/synced", "", 10*time.Second)
}

func TestDeploy_Delete(t *testing.T) {
	gw := startGatewayWithOpts(t, "test", []string{"CONFIG_SYNC_INTERVAL=0"})

	gw.DeployFragment("synced", syncedFragment)
	if got := bodyOf(gw, "/synced"); got != "synced" {
		t.Fatalf("after deploy: body %q, want %q", got, "synced")
	}

	if code := deleteFragment(t, gw, "synced"); code != http.StatusOK {
		t.Fatalf("DELETE: got %d, want 200", code)
	}
	if got := bodyOf(gw, "/synced"); got == "synced" {
		t.Error("route still served after DELETE")
	}
	if _, ok := gw.gcs.Get(gw.bucket, gw.projectID+"/synced.caddyfile"); ok {
		t.Error("fragment still in GCS after DELETE")
	}

	if code := deleteFragment(t, gw, "synced"); code != http.StatusNotFound {
		t.Errorf("second DELETE: got %d, want 404", code)
	}
}
