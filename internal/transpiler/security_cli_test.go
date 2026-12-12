package transpiler_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/securitytest"
	"caddygee/internal/transpiler"
)

const cliSecretMarker = "CLI06_OUTSIDE_SECRET_7f3a"

// writeJSBundle writes <root>/b/apiproxy with one JavaScript policy using
// resourceURL, and a file outside the bundle holding cliSecretMarker.
func writeJSBundle(t *testing.T, resourceURL string) (bundleDir, outside string) {
	t.Helper()
	root := t.TempDir()
	outside = filepath.Join(root, "ci-secret.env")
	files := map[string]string{
		"ci-secret.env": "TOP_SECRET=" + cliSecretMarker + "\n",
		"b/apiproxy/proxies/default.xml": `<ProxyEndpoint name="default">
  <PreFlow><Request><Step><Name>JS-1</Name></Step></Request></PreFlow>
  <HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
  <RouteRules><RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule></RouteRules>
</ProxyEndpoint>`,
		"b/apiproxy/targets/default.xml": `<TargetEndpoint name="default"><HTTPTargetConnection><URL>https://example.com</URL></HTTPTargetConnection></TargetEndpoint>`,
		"b/apiproxy/policies/JS-1.xml":    `<Javascript name="JS-1"><ResourceURL>` + resourceURL + `</ResourceURL></Javascript>`,
		"b/apiproxy/resources/jsc/ok.js":  "var ok = 1;\n",
	}
	for p, body := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(root, "b"), outside
}

func transpileFragment(t *testing.T, dir string) string {
	t.Helper()
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true})
	if err != nil {
		// Refusing the bundle outright is an acceptable fix.
		return ""
	}
	return out
}

func TestSecurity_CLI06_JSCResourceTraversalNotEmbedded(t *testing.T) {
	securitytest.Open(t, "CLI-06")
	for _, url := range []string{"jsc://../../../../ci-secret.env", "jsc://../../../../b/../ci-secret.env"} {
		dir, _ := writeJSBundle(t, url)
		if out := transpileFragment(t, dir); strings.Contains(out, cliSecretMarker) {
			t.Errorf("ResourceURL %q read a file outside resources/jsc into the fragment:\n%s", url, out)
		}
	}
}

func TestSecurity_CLI06_JSCResourceSymlinkNotFollowedOutside(t *testing.T) {
	securitytest.Open(t, "CLI-06")
	dir, outside := writeJSBundle(t, "jsc://link.js")
	if err := os.Symlink(outside, filepath.Join(dir, "apiproxy", "resources", "jsc", "link.js")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	if out := transpileFragment(t, dir); strings.Contains(out, cliSecretMarker) {
		t.Errorf("symlinked jsc resource pulled a file outside the bundle into the fragment:\n%s", out)
	}
}

func TestSecurity_CLI06_JSCResourceInsideBundleStillWorks(t *testing.T) {
	dir, _ := writeJSBundle(t, "jsc://ok.js")
	if out := transpileFragment(t, dir); !strings.Contains(out, "var ok = 1;") {
		t.Errorf("a normal jsc resource was not embedded:\n%s", out)
	}
}
