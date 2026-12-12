package transpiler_test

import (
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/securitytest"
	"caddygee/internal/transpiler"
)

// Every verify_api_key the transpiler emits must carry the proxy's base path,
// whatever handler it is nested in (Flow subroutes, PostFlow, conditions).
func TestSecurity_AUTH02_EveryVerifyAPIKeyGetsBasePath(t *testing.T) {
	securitytest.Open(t, "AUTH-02")
	b, err := apigee.ParseBundle(testdataPath("security", "AUTH", "flow_key", "apiproxy"))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	out, err := transpiler.Emit(b, transpiler.Options{Format: "caddyfile", Fragment: true})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	blocks := strings.Split(out, "verify_api_key {")[1:]
	if len(blocks) < 2 {
		t.Fatalf("expected verify_api_key in the Flow and the PostFlow, got %d:\n%s", len(blocks), out)
	}
	for i, blk := range blocks {
		body := blk[:strings.Index(blk, "}")]
		if !strings.Contains(body, "base_path /auth-orders") {
			t.Errorf("verify_api_key #%d has no base_path /auth-orders, so it matches products against the stripped request path and a key for any other proxy is accepted (K-2):\nverify_api_key {%s}", i+1, body)
		}
	}
}
