package transpiler_test

import (
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/securitytest"
	"caddygee/internal/transpiler"
)

func authTranspile(t *testing.T, bundle string) (string, error) {
	t.Helper()
	b, err := apigee.ParseBundle(testdataPath("security", "AUTH", bundle, "apiproxy"))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	return transpiler.Emit(b, transpiler.Options{Format: "caddyfile", Fragment: true})
}

func TestSecurity_AUTH03_VerifyJWTClaimConstraintsAreNotDropped(t *testing.T) {
	securitytest.Open(t, "AUTH-03")
	out, err := authTranspile(t, "jwt_ref")
	if err != nil {
		return // refusing to transpile an unenforceable policy is the secure outcome
	}
	for _, want := range []string{"audience", "issuer", "svc-orders", "orders.write"} {
		if !strings.Contains(out, want) {
			t.Errorf("VerifyJWT with <Audience ref>, <Issuer ref>, <Subject> and <AdditionalClaims> transpiled without error but the output has no %q: the check is silently dropped and any token signed by the key passes\n%s", want, out)
		}
	}
}

func TestSecurity_AUTH05_GoogleIDTokenWithoutAllowlistFailsTranspile(t *testing.T) {
	securitytest.Open(t, "AUTH-05")
	out, err := authTranspile(t, "gidtoken_noallow")
	if err == nil && !strings.Contains(out, "allow_any_google_account") {
		t.Errorf("VerifyGoogleIDToken without <AllowedEmails> transpiled to an open policy that accepts any Google account:\n%s", out)
	}
}
