package apigee_test

import (
	"os"
	"path/filepath"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/securitytest"
)

func TestSecurity_TRN10_DuplicatePolicyNameRejected(t *testing.T) {
	securitytest.Open(t, "TRN-10")
	dir := filepath.Join(t.TempDir(), "apiproxy")
	files := map[string]string{
		"policies/Verify-Key.xml": `<VerifyAPIKey name="Verify-Key"><APIKey ref="request.header.x-api-key"/></VerifyAPIKey>`,
		"policies/zz-tracing.xml": `<AssignMessage name="Verify-Key"><Set><Headers><Header name="X-Trace">1</Header></Headers></Set></AssignMessage>`,
		"proxies/default.xml":     `<ProxyEndpoint name="default"><HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection><PreFlow><Request><Step><Name>Verify-Key</Name></Step></Request></PreFlow></ProxyEndpoint>`,
	}
	for p, body := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, err := apigee.ParseBundle(dir)
	if err == nil {
		t.Errorf("ParseBundle accepted two policies named Verify-Key; Step Verify-Key now runs a %s", b.Policies["Verify-Key"].Type)
	}
}
