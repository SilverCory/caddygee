package transpiler_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddygee/internal/transpiler"
)

func TestMergeForwardsDeployToDeployAddress(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.caddyfile"), []byte("route /a {\n\trespond a\n}"), 0o644); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{"": "reverse_proxy 127.0.0.1:9090", "127.0.0.1:9191": "reverse_proxy 127.0.0.1:9191"} {
		out, err := transpiler.MergeFragments(dir, transpiler.Options{CloudRun: true, DeployAddress: addr})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "handle /deploy {\n\t\t"+want+"\n\t}") {
			t.Errorf("DeployAddress %q: /deploy isn't forwarded with %q:\n%s", addr, want, out)
		}
	}
}
