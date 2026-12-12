package apigeecompat

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/go-jose/go-jose/v4"
	"go.uber.org/zap"

	"caddygee/internal/securitytest"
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

// --- AUTH-04 ---------------------------------------------------------------

func TestSecurity_AUTH04_NegativeKeyCacheIsBounded(t *testing.T) {
	securitytest.Open(t, "AUTH-04")
	c := newTTLCache[apiKeyDoc](5 * time.Minute)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	const n = 300_000
	for i := 0; i < n; i++ {
		c.Set(hashKey(fmt.Sprintf("random-%d", i)), nil)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	grown := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if grown > 16<<20 {
		t.Errorf("caching %d unknown API keys grew the heap by %d MiB and nothing evicts them: random keys from any client exhaust gateway memory", n, grown>>20)
	}
	runtime.KeepAlive(c)
}

// --- AUTH-05 ---------------------------------------------------------------

func TestSecurity_AUTH05_GoogleIDTokenRequiresAllowlist(t *testing.T) {
	securitytest.Open(t, "AUTH-05")
	v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "https://gateway.example.com"}
	if err := v.Provision(ZeroContext()); err == nil {
		t.Error("verify_google_idtoken provisioned with no allowed_emails: any Google account on the internet can mint a token for this audience and pass")
	}
}

// --- AUTH-06 ---------------------------------------------------------------

type authJWKSServer struct {
	srv     *httptest.Server
	fetches atomic.Int64
	fail    atomic.Bool
	delay   time.Duration
}

func newAuthJWKSServer(t *testing.T, keys jose.JSONWebKeySet, delay time.Duration) *authJWKSServer {
	s := &authJWKSServer{delay: delay}
	body, _ := json.Marshal(keys)
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.fetches.Add(1)
		time.Sleep(s.delay)
		if s.fail.Load() {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func authJWKSVerifier(t *testing.T, uri string) *VerifyJWT {
	t.Helper()
	v := &VerifyJWT{Algorithm: "RS256", JWKSURI: uri, PolicyName: "P", Issuer: authIss, Audience: authAud}
	v.logger = zap.NewNop()
	v.jwksClient = &http.Client{Timeout: 10 * time.Second}
	return v
}

func TestSecurity_AUTH06_JWKSServesStaleKeysWhenRefreshFails(t *testing.T) {
	securitytest.Open(t, "AUTH-06")
	k, _, _ := authKeys(t)
	jwks := newAuthJWKSServer(t, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "a", Algorithm: "RS256", Use: "sig"}}}, 0)
	v := authJWKSVerifier(t, jwks.srv.URL)
	tok := authSign(t, jose.RS256, k, "a", authGoodClaims())
	if code, _, _ := authServe(v, authBearer(tok)); code != http.StatusOK {
		t.Fatalf("first request: got %d, want 200", code)
	}
	jwks.fail.Store(true)
	v.jwksMu.Lock()
	v.jwksFetched = time.Now().Add(-6 * time.Minute)
	v.jwksMu.Unlock()
	if code, _, _ := authServe(v, authBearer(tok)); code != http.StatusOK {
		t.Errorf("after the JWKS endpoint started failing, a valid token got %d: the last good key set is discarded, so an identity-provider outage rejects every request", code)
	}
}

func TestSecurity_AUTH06_JWKSRefreshIsSingleFlightWithBackoff(t *testing.T) {
	securitytest.Open(t, "AUTH-06")
	k, _, _ := authKeys(t)
	jwks := newAuthJWKSServer(t, jose.JSONWebKeySet{}, 200*time.Millisecond)
	jwks.fail.Store(true)
	v := authJWKSVerifier(t, jwks.srv.URL)
	tok := authSign(t, jose.RS256, k, "a", authGoodClaims())
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); authServe(v, authBearer(tok)) }()
	}
	wg.Wait()
	if n := jwks.fetches.Load(); n > 2 {
		t.Errorf("10 concurrent requests made %d JWKS fetches in %v: each request refetches in turn under one lock, so a slow identity provider stalls every request", n, time.Since(start).Round(time.Millisecond))
	}
}

func TestSecurity_AUTH06_JWKSRequiresHTTPS(t *testing.T) {
	securitytest.Open(t, "AUTH-06")
	v := &VerifyJWT{Algorithm: "RS256", JWKSURI: "http://idp.example.com/jwks", PolicyName: "P"}
	if err := v.Provision(ZeroContext()); err == nil {
		t.Error("verify_jwt accepted a plain http:// jwks_uri: verification keys can be swapped by anyone on the network path")
	}
}

func TestSecurity_AUTH06_JWKSRejectsErrorStatus(t *testing.T) {
	securitytest.Open(t, "AUTH-06")
	k, _, _ := authKeys(t)
	body, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "a", Algorithm: "RS256", Use: "sig"}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	v := authJWKSVerifier(t, srv.URL)
	if code, _, _ := authServe(v, authBearer(authSign(t, jose.RS256, k, "a", authGoodClaims()))); code == http.StatusOK {
		t.Error("verify_jwt used keys from a JWKS response with status 404: the status code is not checked")
	}
}

// --- AUTH-07 ---------------------------------------------------------------

func TestSecurity_AUTH07_JWTWithoutValidExpIsRejected(t *testing.T) {
	securitytest.Open(t, "AUTH-07")
	k, _, _ := authKeys(t)
	v := authStaticJWT(t)
	cases := map[string]map[string]any{
		"no exp":            {"iss": authIss, "aud": authAud},
		"string exp":        {"iss": authIss, "aud": authAud, "exp": "1"},
		"string future nbf": {"iss": authIss, "aud": authAud, "exp": float64(time.Now().Add(time.Hour).Unix()), "nbf": "99999999999"},
	}
	for name, claims := range cases {
		if code, _, _ := authServe(v, authBearer(authSign(t, jose.RS256, k, "", claims))); code != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want 401: a token without a usable expiry is accepted forever", name, code)
		}
	}
}

// --- AUTH-08 ---------------------------------------------------------------

func TestSecurity_AUTH08_BypassEnvDoesNotDisableIDTokenChecks(t *testing.T) {
	securitytest.Open(t, "AUTH-08")
	t.Setenv("CADDYGEE_BYPASS_IDTOKEN", "1")
	v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "https://gateway.example.com", AllowedEmails: []string{"allowed@example.com"}}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if code, next, _ := authServe(v, authBearer("allowed@example.com")); code != http.StatusUnauthorized || next {
		t.Errorf("with CADDYGEE_BYPASS_IDTOKEN=1 the bearer string %q passed (status %d): an environment variable in the release binary turns off verification", "allowed@example.com", code)
	}
}

// --- AUTH-09 ---------------------------------------------------------------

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

func TestSecurity_AUTH09_UnknownSubdirectivesAreRejected(t *testing.T) {
	securitytest.Open(t, "AUTH-09")
	cases := []struct{ directive, body string }{
		{"verify_jwt", "policy_name P\njwks_uri https://idp.example.com/jwks\naudiance orders-api"},
		{"verify_jwt", "policy_name P\njwks_uri https://idp.example.com/jwks\nisuer https://idp.example.com"},
		{"verify_google_idtoken", "policy_name G\naudience https://gw.example.com\nallowed_email ops@example.com"},
		{"google_auth", "audiance https://svc.example.com"},
	}
	for _, c := range cases {
		if _, err := authParse(t, c.directive, c.body); err == nil {
			t.Errorf("%s accepted a misspelled subdirective in %q: the check it meant to configure is silently dropped", c.directive, c.body)
		}
	}
}

// --- AUTH-11 ---------------------------------------------------------------

func TestSecurity_AUTH11_VerifiedIDTokenIsNotForwardedUpstream(t *testing.T) {
	securitytest.Open(t, "AUTH-11")
	orig := googleIDTokenValidate
	defer func() { googleIDTokenValidate = orig }()
	googleIDTokenValidate = func(_ context.Context, token, _ string) (string, string, string, error) {
		return "caller@my-project.iam.gserviceaccount.com", "1", "", nil
	}
	v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "https://gateway.example.com", AllowedEmails: []string{"caller@my-project.iam.gserviceaccount.com"}}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	code, next, upstream := authServe(v, authBearer("caller-id-token"))
	if code != http.StatusOK || !next {
		t.Fatalf("valid token rejected: %d", code)
	}
	if strings.Contains(upstream, "caller-id-token") {
		t.Errorf("the caller's verified ID token reached the tenant upstream as %q: its audience is the gateway URL, the same audience /deploy and the admin API accept, so the upstream can replay it", upstream)
	}
}

// --- Fuzz: JWT acceptance ---------------------------------------------------

// authIndependentlyValid reports whether tok is an RS256 JWS signed by key with
// a numeric, unexpired exp, iss == authIss and aud containing authAud.
func authIndependentlyValid(tok string, key *rsa.PublicKey) (bool, string) {
	jws, err := jose.ParseSigned(tok, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(jws.Signatures) != 1 {
		return false, "not a single-signature RS256 JWS"
	}
	payload, err := jws.Verify(key)
	if err != nil {
		return false, "signature does not verify with the configured key"
	}
	var c map[string]any
	if err := json.Unmarshal(payload, &c); err != nil {
		return false, "payload is not a JSON object"
	}
	exp, ok := c["exp"].(float64)
	if !ok || time.Unix(int64(exp), 0).Before(time.Now()) {
		return false, "exp missing, non-numeric or past"
	}
	if iss, _ := c["iss"].(string); iss != authIss {
		return false, "wrong iss"
	}
	if !claimMatchesAudience(c["aud"], authAud) {
		return false, "wrong aud"
	}
	return true, ""
}

func authJWTSeeds(t testing.TB) []string {
	k, other, p := authKeys(t)
	good := authGoodClaims()
	expired := authGoodClaims()
	expired["exp"] = float64(time.Now().Add(-time.Hour).Unix())
	wrongAud := authGoodClaims()
	wrongAud["aud"] = "payments-api"
	wrongIss := authGoodClaims()
	wrongIss["iss"] = "https://evil.example.com"
	b, _ := json.Marshal(good)
	none := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + base64.RawURLEncoding.EncodeToString(b) + "."
	valid := authSign(t, jose.RS256, k, "a", good)
	parts := strings.Split(valid, ".")
	return []string{
		valid,
		authSign(t, jose.RS256, k, "", good),
		authSign(t, jose.RS512, k, "a", good),
		authSign(t, jose.RS256, other, "a", good),
		authSign(t, jose.RS256, k, "a", expired),
		authSign(t, jose.RS256, k, "a", wrongAud),
		authSign(t, jose.RS256, k, "a", wrongIss),
		authSign(t, jose.HS256, []byte(p), "a", good),
		authSign(t, jose.HS256, []byte("shared-secret-shared-secret-0123456789"), "h", good),
		authSign(t, jose.RS256, k, "../../etc/passwd", good),
		none,
		parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"`+authIss+`","aud":"`+authAud+`","exp":99999999999,"admin":true}`)) + "." + parts[2],
		strings.ToLower(valid),
		valid + "." + parts[2],
		"",
	}
}

// FuzzVerifyJWTToken: no token reaches the next handler unless it is RS256,
// signed by the configured key (static PEM or the right JWKS entry), with a
// numeric unexpired exp, the configured iss and the configured aud.
func FuzzVerifyJWTToken(f *testing.F) {
	k, _, _ := authKeys(f)
	for _, s := range authJWTSeeds(f) {
		f.Add(s, false)
		f.Add(s, true)
	}
	static := authStaticJWT(f)
	keys := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: []byte("shared-secret-shared-secret-0123456789"), KeyID: "h", Algorithm: "HS256", Use: "sig"},
		{Key: &k.PublicKey, KeyID: "a", Algorithm: "RS256", Use: "sig"},
	}}
	body, _ := json.Marshal(keys)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(body) }))
	f.Cleanup(jwksSrv.Close)
	jwks := &VerifyJWT{Algorithm: "RS256", JWKSURI: jwksSrv.URL, PolicyName: "P", Issuer: authIss, Audience: authAud,
		logger: zap.NewNop(), jwksClient: &http.Client{Timeout: 5 * time.Second}}

	f.Fuzz(func(t *testing.T, tok string, useJWKS bool) {
		if len(tok) > 16<<10 {
			return
		}
		v := static
		if useJWKS {
			v = jwks
		}
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.Header["Authorization"] = []string{"Bearer " + tok}
		code, next, _ := authServe(v, r)
		if !next {
			if code != http.StatusUnauthorized {
				t.Errorf("rejected token got status %d, want 401", code)
			}
			return
		}
		if ok, why := authIndependentlyValid(tok, &k.PublicKey); !ok {
			t.Errorf("verify_jwt (jwks=%v) accepted a token that is not valid: %s\ntoken: %q", useJWKS, why, tok)
		}
	})
}

// --- Fuzz: API key product matching ------------------------------------------

// FuzzAPIKeyProductMatching: a product only covers requests at or under one of
// its non-root base paths, on a segment boundary.
func FuzzAPIKeyProductMatching(f *testing.F) {
	securitytest.Open(f, "CLI-05") // / and empty base paths cover every path; tenant binding (AUTH-01) is tested in integration
	seeds := [][2]string{
		{"/orders", "/orders"}, {"/orders", "/orders/x"}, {"/orders", "/ordersx"},
		{"/orders/", "/orders"}, {"/", "/payments"}, {"", "/payments"},
		{"/x", "/x/y"}, {"/orders/v2", "/orders"}, {"/a,/b", "/b/c"}, {"/ORDERS", "/orders"},
		{"/orders", "/orders/../payments"}, {"/orders", "//orders"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, basePathsCSV, path string) {
		var bps []string
		if basePathsCSV != "" {
			bps = strings.Split(basePathsCSV, ",")
		}
		v := &VerifyAPIKey{productCache: newTTLCache[productDoc](time.Minute)}
		v.productCache.Set("p", &productDoc{Name: "p", BasePaths: bps})
		prod, _, err := v.findMatchingProduct(context.Background(), []string{"p"}, path)
		if err != nil || prod == nil {
			return
		}
		for _, bp := range bps {
			bp = strings.TrimSuffix(bp, "/")
			if bp != "" && (path == bp || strings.HasPrefix(path, bp+"/")) {
				return
			}
		}
		t.Errorf("product with base_paths %q covered path %q: not at or under a non-root base path on a segment boundary", bps, path)
	})
}

// --- Fuzz: auth Caddyfile parsing --------------------------------------------

// FuzzAuthCaddyfileParse: parsing never panics, and a value given to an
// enforcement subdirective (audience, issuer, allowed_emails, algorithm,
// api_key_ref) is never silently lost when the parse succeeds.
func FuzzAuthCaddyfileParse(f *testing.F) {
	seeds := [][2]string{
		{"verify_jwt", "policy_name P\naudience a\nissuer i\njwks_uri https://x/jwks"},
		{"verify_jwt", "audience a\naudience b"},
		{"verify_jwt", "algorithm HS256\npublic_key `k`"},
		{"verify_google_idtoken", "policy_name G\naudience https://gw\nallowed_emails a@x b@x\nallowed_emails c@x"},
		{"verify_google_idtoken", "allowed_emails"},
		{"verify_api_key", "api_key_ref request.header.x-api-key\npassthrough"},
		{"google_auth", "audience https://svc"},
		{"verify_jwt", "audience \"a b\"\n}\n{"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, directive, body string) {
		switch directive {
		case "verify_jwt", "verify_google_idtoken", "verify_api_key", "google_auth":
		default:
			return
		}
		src := directive + " {\n" + body + "\n}"
		toks, err := caddyfile.Tokenize([]byte(src), "fuzz")
		if err != nil {
			return
		}
		h, perr := authParse(t, directive, body)
		if perr != nil || h == nil {
			return
		}
		// Expected values: first token on each line inside the outer block.
		want := map[string][]string{}
		depth, line := 0, -1
		for i, tk := range toks {
			switch tk.Text {
			case "{":
				depth++
				continue
			case "}":
				depth--
				continue
			}
			if depth != 1 || tk.Line == line {
				continue
			}
			line = tk.Line
			var args []string
			for j := i + 1; j < len(toks) && toks[j].Line == tk.Line && toks[j].Text != "{" && toks[j].Text != "}"; j++ {
				args = append(args, toks[j].Text)
			}
			if len(args) > 0 {
				want[tk.Text] = append(want[tk.Text], args...)
			}
		}
		check := func(name, got string) {
			vals := want[name]
			if len(vals) == 0 {
				return
			}
			found := false
			for _, v := range vals {
				if v == got {
					found = true
				}
			}
			if !found {
				t.Errorf("%s %s %v parsed to %q: the configured value was lost\ninput:\n%s", directive, name, vals, got, src)
			}
		}
		switch m := h.(type) {
		case *VerifyJWT:
			check("audience", m.Audience)
			check("issuer", m.Issuer)
			check("algorithm", m.Algorithm)
		case *VerifyGoogleIDToken:
			check("audience", m.Audience)
			for _, e := range want["allowed_emails"] {
				ok := false
				for _, g := range m.AllowedEmails {
					ok = ok || g == e
				}
				if !ok {
					t.Errorf("allowed_emails entry %q lost\ninput:\n%s", e, src)
				}
			}
		case *VerifyAPIKey:
			check("api_key_ref", m.APIKeyRef)
		case *GoogleAuth:
			check("audience", m.Audience)
		}
		if os.Getenv(securitytest.RunOpenEnv) != "" {
			known := map[string]map[string]bool{
				"verify_jwt":            {"algorithm": true, "public_key": true, "jwks_uri": true, "issuer": true, "audience": true, "policy_name": true},
				"verify_google_idtoken": {"policy_name": true, "audience": true, "allowed_emails": true},
				"verify_api_key":        {"api_key_ref": true, "policy_name": true, "collection": true, "passthrough": true},
				"google_auth":           {"audience": true},
			}[directive]
			for name := range want {
				if !known[name] {
					t.Errorf("AUTH-09: %s accepted unknown subdirective %q", directive, name)
				}
			}
		}
	})
}

// --- AUTH-12 ---------------------------------------------------------------

func TestSecurity_AUTH12_DuplicateAuthorizationHeadersAreNotForwarded(t *testing.T) {
	securitytest.Open(t, "AUTH-12")
	k, other, _ := authKeys(t)
	valid := authSign(t, jose.RS256, k, "", authGoodClaims())
	forgedClaims := authGoodClaims()
	forgedClaims["sub"] = "admin"
	forged := authSign(t, jose.RS256, other, "", forgedClaims)

	orig := googleIDTokenValidate
	defer func() { googleIDTokenValidate = orig }()
	googleIDTokenValidate = func(_ context.Context, token, _ string) (string, string, string, error) {
		if token != "verified-id-token" {
			return "", "", "", fmt.Errorf("invalid")
		}
		return "caller@example.com", "1", "", nil
	}
	gid := &VerifyGoogleIDToken{PolicyName: "G", Audience: "https://gateway.example.com", AllowedEmails: []string{"caller@example.com"}}
	if err := gid.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	cases := []struct {
		name            string
		h               caddyhttp.MiddlewareHandler
		verified, extra string
	}{
		{"verify_jwt", authStaticJWT(t), valid, forged},
		{"verify_google_idtoken", gid, "verified-id-token", "forged-id-token"},
	}
	for _, c := range cases {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.Header["Authorization"] = []string{"Bearer " + c.verified, "Bearer " + c.extra}
		var seen []string
		fs := &FlowState{vars: map[string]interface{}{}}
		r = r.WithContext(context.WithValue(r.Context(), flowStateKey, fs))
		w := httptest.NewRecorder()
		_ = c.h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			seen = r.Header.Values("Authorization")
			return nil
		}))
		for _, v := range seen {
			if strings.Contains(v, c.extra) {
				t.Errorf("%s verified the first Authorization header and passed an unverified second one upstream (%d values): a backend that reads the last value, or decodes the gateway-verified JWT without checking it, trusts forged claims", c.name, len(seen))
			}
		}
	}
}
