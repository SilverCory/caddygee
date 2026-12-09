//go:build integration

package integration_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cliDeploy runs caddygee-cli deploy against gw with the bypass-auth token
// (the project ID) on stdin, and returns its combined output.
func cliDeploy(t *testing.T, gw *gatewayHandle, dir string, extra ...string) (string, error) {
	t.Helper()
	args := append([]string{"deploy",
		"--url", "http://localhost:" + gw.deployPort + "/deploy",
		"--insecure", "--token-file", "-", "--dir", dir,
	}, extra...)
	cmd := exec.Command(caddygeeCLIBin, args...)
	cmd.Stdin = strings.NewReader(gw.projectID)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func writeFragment(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name+".caddyfile"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCLIDeploy_ChangedOnlyAndPrune(t *testing.T) {
	gw := startGateway(t, "test")
	dir := t.TempDir()
	writeFragment(t, dir, "one", "route /one {\n\trespond \"one\" 200\n}")
	writeFragment(t, dir, "two", "route /two {\n\trespond \"two\" 200\n}")

	out, err := cliDeploy(t, gw, dir, "--changed-only")
	if err != nil {
		t.Fatalf("first deploy: %v\n%s", err, out)
	}
	if !strings.Contains(out, "2 deployed, 0 removed, 0 unchanged, 0 failed") {
		t.Fatalf("first deploy output:\n%s", out)
	}
	waitForBody(t, gw, "/one", "one", 5*time.Second)

	// Another project's fragment must not be listed, so --prune leaves it alone.
	gw.gcs.Put(gw.bucket, "other-project/other.caddyfile", "route /other {\n\trespond \"other\" 200\n}")

	// Unchanged fragments are skipped; a dropped one is pruned.
	os.Remove(filepath.Join(dir, "two.caddyfile"))
	out, err = cliDeploy(t, gw, dir, "--changed-only", "--prune")
	if err != nil {
		t.Fatalf("second deploy: %v\n%s", err, out)
	}
	if !strings.Contains(out, "0 deployed, 1 removed, 1 unchanged, 0 failed") {
		t.Fatalf("second deploy output:\n%s", out)
	}
	if _, ok := gw.gcs.Get(gw.bucket, gw.projectID+"/two.caddyfile"); ok {
		t.Error("two still stored after prune")
	}
	if _, ok := gw.gcs.Get(gw.bucket, gw.projectID+"/one.caddyfile"); !ok {
		t.Error("one removed by prune")
	}
	if _, ok := gw.gcs.Get(gw.bucket, "other-project/other.caddyfile"); !ok {
		t.Error("another project's fragment removed by prune")
	}
}

func TestCLIDeploy_ReportsRejectedFragmentAndCarriesOn(t *testing.T) {
	gw := startGateway(t, "test")
	dir := t.TempDir()
	writeFragment(t, dir, "a-broken", "route /broken {\n\tnot_a_directive\n}")
	writeFragment(t, dir, "b-good", "route /good {\n\trespond \"good\" 200\n}")

	out, err := cliDeploy(t, gw, dir)
	if err == nil {
		t.Fatalf("expected a non-zero exit\n%s", out)
	}
	if !strings.Contains(out, "FAILED deploy a-broken: HTTP 400") || !strings.Contains(out, "deployed b-good") {
		t.Fatalf("output:\n%s", out)
	}
	waitForBody(t, gw, "/good", "good", 5*time.Second)
}

func TestCLIDeploy_RefusesPlainHTTPWithoutInsecure(t *testing.T) {
	buildBinaries(t)
	dir := t.TempDir()
	writeFragment(t, dir, "a", "route /a {\n\trespond \"a\" 200\n}")
	cmd := exec.Command(caddygeeCLIBin, "deploy", "--url", "http://localhost:1/deploy", "--token-file", "-", "--dir", dir)
	cmd.Stdin = strings.NewReader("tok")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "must use https") {
		t.Fatalf("err = %v\n%s", err, out)
	}
}
