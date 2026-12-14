package apigeecompat

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/go-jose/go-jose/v4"
)

const (
	authIss = "https://idp.example.com"
	authAud = "orders-api"
)

var (
	authKeyOnce sync.Once
	authKey     *rsa.PrivateKey
	authOther   *rsa.PrivateKey
	authPEM     string
)

func authKeys(t testing.TB) (*rsa.PrivateKey, *rsa.PrivateKey, string) {
	t.Helper()
	authKeyOnce.Do(func() {
		var err error
		if authKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		if authOther, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&authKey.PublicKey)
		authPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	})
	return authKey, authOther, authPEM
}

func authSign(t testing.TB, alg jose.SignatureAlgorithm, key any, kid string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if kid != "" {
		opts = opts.WithHeader("kid", kid)
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	b, _ := json.Marshal(claims)
	o, err := s.Sign(b)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	c, _ := o.CompactSerialize()
	return c
}

func authGoodClaims() map[string]any {
	return map[string]any{"iss": authIss, "aud": authAud, "sub": "svc", "exp": float64(time.Now().Add(time.Hour).Unix())}
}

func authStaticJWT(t testing.TB) *VerifyJWT {
	t.Helper()
	_, _, p := authKeys(t)
	v := &VerifyJWT{Algorithm: "RS256", PublicKey: p, PolicyName: "P", Issuer: authIss, Audience: authAud}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	return v
}

// authServe runs h with a fresh flow state and reports the status and whether
// the next handler ran, and the Authorization header the next handler saw.
func authServe(h caddyhttp.MiddlewareHandler, r *http.Request) (code int, nextRan bool, upstreamAuth string) {
	fs := &FlowState{vars: map[string]interface{}{}}
	r = r.WithContext(context.WithValue(r.Context(), flowStateKey, fs))
	w := httptest.NewRecorder()
	_ = h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		nextRan = true
		upstreamAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
		return nil
	}))
	return w.Code, nextRan, upstreamAuth
}

func authBearer(tok string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/x", nil)
	r.Header.Set("Authorization", "Bearer "+tok)
	return r
}

func authParse(t testing.TB, directive string, body string) (caddyhttp.MiddlewareHandler, error) {
	t.Helper()
	src := directive + " {\n" + body + "\n}"
	h := httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser(src)}
	switch directive {
	case "verify_jwt":
		return parseVerifyJWTCaddyfile(h)
	case "verify_google_idtoken":
		return parseVerifyGoogleIDTokenCaddyfile(h)
	case "verify_api_key":
		return parseVerifyAPIKeyCaddyfile(h)
	case "google_auth":
		return parseGoogleAuthCaddyfile(h)
	}
	t.Fatalf("unknown directive %s", directive)
	return nil, nil
}
