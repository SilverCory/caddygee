package apigeecompat

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/go-jose/go-jose/v4"
	"go.uber.org/zap"
)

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

func TestSecurity_AUTH12_DuplicateAuthorizationHeadersAreNotForwarded(t *testing.T) {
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

// authServeVars is authServe with flow variables set before h runs.
func authServeVars(h caddyhttp.MiddlewareHandler, r *http.Request, vars map[string]any) (int, bool) {
	fs := &FlowState{vars: map[string]interface{}{}}
	for k, v := range vars {
		fs.vars[k] = v
	}
	r = r.WithContext(context.WithValue(r.Context(), flowStateKey, fs))
	w := httptest.NewRecorder()
	nextRan := false
	_ = h.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		nextRan = true
		return nil
	}))
	return w.Code, nextRan
}

func TestSecurity_AUTH03_RefAndClaimChecksEnforced(t *testing.T) {
	k, _, p := authKeys(t)
	v := &VerifyJWT{Algorithm: "RS256", PublicKey: p, PolicyName: "P",
		IssuerRef: "private.iss", AudienceRef: "private.aud", SubjectRef: "private.sub",
		Claims: []JWTClaim{
			{Name: "scope", Values: []string{"orders.write"}},
			{Name: "level", Type: "number", Values: []string{"3"}},
			{Name: "internal", Type: "boolean", Values: []string{"true"}},
			{Name: "groups", Array: true, Values: []string{"a", "b"}},
			{Name: "tenant", Ref: "private.tenant"},
			{Name: "roles", Array: true, Ref: "private.roles"},
		}}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	vars := func() map[string]any {
		return map[string]any{"private.iss": authIss, "private.aud": authAud, "private.sub": "svc",
			"private.tenant": "t1", "private.roles": []any{"r1", "r2"}}
	}
	claims := func() map[string]any {
		c := authGoodClaims()
		c["scope"], c["level"], c["internal"] = "orders.write", 3, true
		c["groups"], c["tenant"], c["roles"] = []string{"b", "a"}, "t1", []string{"r2", "r1"}
		return c
	}
	call := func(c map[string]any, vs map[string]any) int {
		code, _ := authServeVars(v, authBearer(authSign(t, jose.RS256, k, "", c)), vs)
		return code
	}
	if got := call(claims(), vars()); got != http.StatusOK {
		t.Fatalf("token meeting every check got %d", got)
	}
	badClaims := map[string]func(map[string]any){
		"wrong iss":        func(c map[string]any) { c["iss"] = "https://evil.example.com" },
		"wrong aud":        func(c map[string]any) { c["aud"] = "payments-api" },
		"wrong sub":        func(c map[string]any) { c["sub"] = "admin" },
		"missing scope":    func(c map[string]any) { delete(c, "scope") },
		"scope as array":   func(c map[string]any) { c["scope"] = []string{"orders.write"} },
		"level as string":  func(c map[string]any) { c["level"] = "3" },
		"internal false":   func(c map[string]any) { c["internal"] = false },
		"groups subset":    func(c map[string]any) { c["groups"] = []string{"a"} },
		"groups duplicate": func(c map[string]any) { c["groups"] = []string{"a", "a"} },
		"wrong tenant":     func(c map[string]any) { c["tenant"] = "t2" },
		"roles extra":      func(c map[string]any) { c["roles"] = []string{"r1", "r2", "admin"} },
	}
	for name, f := range badClaims {
		c := claims()
		f(c)
		if got := call(c, vars()); got != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want 401", name, got)
		}
	}
	for _, unset := range []string{"private.iss", "private.aud", "private.sub", "private.tenant", "private.roles"} {
		vs := vars()
		delete(vs, unset)
		if got := call(claims(), vs); got != http.StatusUnauthorized {
			t.Errorf("unset %s: got %d, want 401", unset, got)
		}
	}
}

func TestSecurity_AUTH03_ClaimConfigValidated(t *testing.T) {
	_, _, p := authKeys(t)
	bad := map[string]*VerifyJWT{
		"issuer and ref":   {Issuer: "a", IssuerRef: "b"},
		"claim no value":   {Claims: []JWTClaim{{Name: "x"}}},
		"claim both":       {Claims: []JWTClaim{{Name: "x", Values: []string{"a"}, Ref: "v"}}},
		"claim map":        {Claims: []JWTClaim{{Name: "x", Type: "map", Ref: "v"}}},
		"claim bad number": {Claims: []JWTClaim{{Name: "x", Type: "number", Values: []string{"n"}}}},
		"two values":       {Claims: []JWTClaim{{Name: "x", Values: []string{"a", "b"}}}},
		"no name":          {Claims: []JWTClaim{{Values: []string{"a"}}}},
	}
	for name, v := range bad {
		v.Algorithm, v.PublicKey, v.PolicyName = "RS256", p, "P"
		if err := v.Provision(ZeroContext()); err == nil {
			t.Errorf("%s: Provision accepted an unenforceable claim config", name)
		}
	}
}

func TestSecurity_AUTH03_CaddyfileKeepsClaimChecks(t *testing.T) {
	body := "policy_name P\npublic_key k\nissuer_ref private.iss\naudience_ref private.aud\nsubject svc\n" +
		"claim scope string value orders.write\nclaim groups string array value a b\nclaim n number ref private.n"
	h, err := authParse(t, "verify_jwt", body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := h.(*VerifyJWT)
	if v.IssuerRef != "private.iss" || v.AudienceRef != "private.aud" || v.Subject != "svc" || len(v.Claims) != 3 {
		t.Fatalf("parsed %+v", v)
	}
	if c := v.Claims[1]; !c.Array || strings.Join(c.Values, ",") != "a,b" {
		t.Errorf("array claim parsed as %+v", c)
	}
	if c := v.Claims[2]; c.Type != "number" || c.Ref != "private.n" {
		t.Errorf("ref claim parsed as %+v", c)
	}
	for _, b := range []string{"claim scope", "claim scope string orders.write", "claim s string ref a b", "subject a b"} {
		if _, err := authParse(t, "verify_jwt", "policy_name P\n"+b); err == nil {
			t.Errorf("accepted malformed %q", b)
		}
	}

	// Inside a when block, every check is kept.
	src := "when request.verb = \"GET\" {\n\tverify_jwt {\n\t\t" + strings.ReplaceAll(body, "\n", "\n\t\t") + "\n\t}\n}"
	wh, err := parseConditionalCaddyfile(httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser(src)})
	if err != nil {
		t.Fatalf("when parse: %v", err)
	}
	var inner VerifyJWT
	if err := json.Unmarshal(wh.(*Conditional).Inner, &inner); err != nil {
		t.Fatal(err)
	}
	if inner.IssuerRef != "private.iss" || inner.Subject != "svc" || len(inner.Claims) != 3 {
		t.Errorf("when dropped verify_jwt checks: %s", wh.(*Conditional).Inner)
	}
}

func TestSecurity_AUTH12_SingleCredentialOnly(t *testing.T) {
	k, _, _ := authKeys(t)
	valid := authSign(t, jose.RS256, k, "", authGoodClaims())
	v := authStaticJWT(t)

	r := authBearer(valid)
	if code, _, up := authServe(v, r); code != http.StatusOK || up != "Bearer "+valid {
		t.Fatalf("single valid token: got %d, upstream saw %q", code, up)
	}
	for name, hdr := range map[string][]string{
		"two headers":        {"Bearer " + valid, "Bearer " + valid},
		"comma-joined":       {"Bearer " + valid + ", Bearer x"},
		"space inside token": {"Bearer " + valid + " x"},
		"empty token":        {"Bearer "},
	} {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		r.Header["Authorization"] = hdr
		if code, next, _ := authServe(v, r); code != http.StatusUnauthorized || next {
			t.Errorf("%s: got %d, want 401", name, code)
		}
	}
}

func TestSecurity_AUTH15_JWKSFetchDoesNotFollowRedirects(t *testing.T) {
	k, _, _ := authKeys(t)
	body, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "a", Algorithm: "RS256", Use: "sig"}}})
	var internalHits atomic.Int64
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHits.Add(1)
		_, _ = w.Write(body)
	}))
	defer internal.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/computeMetadata/v1/", http.StatusFound)
	}))
	defer redirector.Close()

	v := &VerifyJWT{Algorithm: "RS256", JWKSURI: redirector.URL + "/jwks", PolicyName: "P", Issuer: authIss, Audience: authAud}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	code, _, _ := authServe(v, authBearer(authSign(t, jose.RS256, k, "a", authGoodClaims())))
	if internalHits.Load() > 0 {
		t.Errorf("the JWKS fetch followed a redirect to another address (%d requests reached it, request got %d): the deploy-time jwks_uri check is bypassed and the gateway makes requests the fragment policy forbids", internalHits.Load(), code)
	}
}

// FuzzAUTH2SingleBearer: a bearer token is returned only from a request with
// exactly one Authorization value, and never contains whitespace or a comma.
func FuzzAUTH2SingleBearer(f *testing.F) {
	f.Add("Bearer abc", "")
	f.Add("Bearer abc", "Bearer def")
	f.Add("Bearer a,b", "")
	f.Add("bearer abc", "")
	f.Add("Bearer  abc", "")
	f.Fuzz(func(t *testing.T, first, second string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header["Authorization"] = []string{first}
		if second != "" {
			r.Header["Authorization"] = append(r.Header["Authorization"], second)
		}
		tok, ok := singleBearer(r)
		if !ok {
			return
		}
		if len(r.Header.Values("Authorization")) != 1 {
			t.Fatalf("accepted %q from %d Authorization values", tok, len(r.Header.Values("Authorization")))
		}
		if tok == "" || strings.ContainsAny(tok, " \t,") || "Bearer "+tok != first {
			t.Fatalf("accepted token %q from %q", tok, first)
		}
	})
}
