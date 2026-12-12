package apigeecompat_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"caddygee/internal/securitytest"
	"caddygee/modules/apigeecompat"
)

// supJWTWithHeaderJWK builds an unsigned RS256 token whose header embeds an RSA
// JWK with a modulus of about modBits bits; withPrivate adds d/p/q.
func supJWTWithHeaderJWK(t *testing.T, modBits int, withPrivate bool) string {
	t.Helper()
	b64 := func(b *big.Int) string { return base64.RawURLEncoding.EncodeToString(b.Bytes()) }
	p, err := rand.Prime(rand.Reader, 64)
	if err != nil {
		t.Fatal(err)
	}
	q, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), uint(modBits)))
	if err != nil {
		t.Fatal(err)
	}
	q.SetBit(q, modBits, 1)
	q.SetBit(q, 0, 1)
	n := new(big.Int).Mul(p, q)
	d, err := rand.Int(rand.Reader, n)
	if err != nil {
		t.Fatal(err)
	}
	jwk := map[string]string{"kty": "RSA", "n": b64(n), "e": "AQAB"}
	// Padding keeps both token variants the same size, so only key handling differs.
	jwk["x-pad"] = base64.RawURLEncoding.EncodeToString(append(append(d.Bytes(), p.Bytes()...), q.Bytes()...))
	if withPrivate {
		delete(jwk, "x-pad")
		jwk["d"], jwk["p"], jwk["q"] = b64(d), b64(p), b64(q)
	}
	hdr, _ := json.Marshal(map[string]any{"alg": "RS256", "jwk": jwk})
	return base64.RawURLEncoding.EncodeToString(hdr) + ".e30.AAAA"
}

func supServeVerifyJWT(t *testing.T, v *apigeecompat.VerifyJWT, token string) (time.Duration, int) {
	t.Helper()
	best := time.Duration(1<<63 - 1)
	code := 0
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodGet, "/orders/x", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		start := time.Now()
		_ = v.ServeHTTP(w, r, terminal)
		if el := time.Since(start); el < best {
			best = el
		}
		code = w.Code
	}
	return best, code
}

func TestSecurity_SUP02_EmbeddedPrivateJWKDoesNotCostCPU(t *testing.T) {
	securitytest.Open(t, "SUP-02")

	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	v := &apigeecompat.VerifyJWT{
		PolicyName: "CheckJWT",
		Algorithm:  "RS256",
		PublicKey:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}
	if err := v.Provision(apigeecompat.ZeroContext()); err != nil {
		t.Fatalf("provision: %v", err)
	}

	// ~85 KB token: well above Caddy's 16 KiB header default, so the gap is
	// large and stable on slow CI runners. The handler has no size limit of its own.
	const modBits = 128000
	baseline, baseCode := supServeVerifyJWT(t, v, supJWTWithHeaderJWK(t, modBits, false))
	crafted, craftedCode := supServeVerifyJWT(t, v, supJWTWithHeaderJWK(t, modBits, true))

	if baseCode != http.StatusUnauthorized || craftedCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for both unsigned tokens, got baseline=%d crafted=%d", baseCode, craftedCode)
	}
	limit := 10*baseline + 25*time.Millisecond
	if crafted > limit {
		t.Errorf("verify_jwt spent %v on a token with an embedded private RSA JWK (same-size public-only token: %v, limit %v): "+
			"go-jose validates attacker-supplied private keys before the signature check (GO-2026-6810); upgrade go-jose/v4 to >= v4.1.6 and reject jwk/jku/x5c headers",
			crafted, baseline, limit)
	}
}
