package transpiler_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

func authJWTPolicy(pemKey, body string) string {
	return `<VerifyJWT name="CheckJWT"><Algorithm>RS256</Algorithm><PublicKey><Value>` + pemKey + `</Value></PublicKey>` + body + `</VerifyJWT>`
}

func authJWTBundle(t *testing.T, policy string) (string, error) {
	t.Helper()
	return trnFragment(t, trnWriteBundle(t, trnBundle{
		Base:     "/orders",
		PreFlow:  `<Request><Step><Name>CheckJWT</Name></Step></Request>`,
		Policies: map[string]string{"CheckJWT": policy},
	}))
}

func authRSA(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

func authSignJWT(t *testing.T, k *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: k}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(claims)
	o, err := s.Sign(b)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := o.CompactSerialize()
	return c
}

// Every VerifyJWT element or variant verify_jwt can't enforce fails the
// transpile with an error naming it.
func TestSecurity_AUTH03_UnenforceableVerifyJWTFailsTranspile(t *testing.T) {
	_, p := authRSA(t)
	cases := map[string]struct{ body, want string }{
		"Source":                     {`<Source>request.header.x-jwt</Source>`, "Source"},
		"Id":                         {`<Id>abc</Id>`, "Id"},
		"TimeAllowance":              {`<TimeAllowance>60s</TimeAllowance>`, "TimeAllowance"},
		"MaxLifespan":                {`<MaxLifespan>1h</MaxLifespan>`, "MaxLifespan"},
		"AdditionalHeaders":          {`<AdditionalHeaders><Claim name="kid">a</Claim></AdditionalHeaders>`, "AdditionalHeaders"},
		"IgnoreUnresolvedVariables":  {`<IgnoreUnresolvedVariables>true</IgnoreUnresolvedVariables>`, "IgnoreUnresolvedVariables"},
		"Issuer value and ref":       {`<Issuer ref="private.iss">https://idp.example.com</Issuer>`, "Issuer"},
		"Issuer twice":               {`<Issuer>a</Issuer><Issuer>b</Issuer>`, "Issuer"},
		"Audience unknown attribute": {`<Audience refx="x">a</Audience>`, "Audience"},
		"empty Subject":              {`<Subject/>`, "Subject"},
		"map claim":                  {`<AdditionalClaims><Claim name="m" type="map" ref="v"/></AdditionalClaims>`, "map"},
		"claim without value":        {`<AdditionalClaims><Claim name="scope"/></AdditionalClaims>`, "scope"},
		"claim bad number":           {`<AdditionalClaims><Claim name="n" type="number">abc</Claim></AdditionalClaims>`, "number"},
		"claim bad array attr":       {`<AdditionalClaims><Claim name="s" array="yes">a</Claim></AdditionalClaims>`, "array"},
		"AdditionalClaims ref":       {`<AdditionalClaims ref="claims"/>`, "AdditionalClaims"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out, err := authJWTBundle(t, authJWTPolicy(p, c.body))
			if err == nil {
				t.Fatalf("transpiled without error, dropping the check:\n%s", out)
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q does not name %q", err, c.want)
			}
		})
	}

	for name, xml := range map[string]string{
		"Value ref":   `<VerifyJWT name="CheckJWT"><Algorithm>RS256</Algorithm><PublicKey><Value ref="private.key"/></PublicKey></VerifyJWT>`,
		"JWKS uriRef": `<VerifyJWT name="CheckJWT"><Algorithm>RS256</Algorithm><PublicKey><JWKS uriRef="private.jwks"/></PublicKey></VerifyJWT>`,
		"JWKS ref":    `<VerifyJWT name="CheckJWT"><Algorithm>RS256</Algorithm><PublicKey><JWKS ref="private.jwks"/></PublicKey></VerifyJWT>`,
		"Certificate": `<VerifyJWT name="CheckJWT"><Algorithm>RS256</Algorithm><PublicKey><Certificate ref="c"/></PublicKey></VerifyJWT>`,
		"SecretKey":   `<VerifyJWT name="CheckJWT"><Algorithm>HS256</Algorithm><SecretKey><Value ref="private.secret"/></SecretKey></VerifyJWT>`,
	} {
		t.Run(name, func(t *testing.T) {
			if out, err := authJWTBundle(t, xml); err == nil {
				t.Fatalf("transpiled without error:\n%s", out)
			}
		})
	}
}

// A transpiled VerifyJWT enforces its ref'd audience, subject and additional
// claims at request time, and legitimate tokens still pass.
func TestSecurity_AUTH03_VerifyJWTClaimsEnforcedEndToEnd(t *testing.T) {
	k, p := authRSA(t)
	frag, err := authJWTBundle(t, authJWTPolicy(p, `
		<Issuer>https://idp.example.com</Issuer>
		<Audience ref="request.header.x-expected-aud"/>
		<Subject>svc-orders</Subject>
		<AdditionalClaims>
			<Claim name="scope">orders.write</Claim>
			<Claim name="level" type="number">3</Claim>
			<Claim name="internal" type="boolean">true</Claim>
			<Claim name="groups" type="string" array="true">a,b</Claim>
		</AdditionalClaims>`))
	if err != nil {
		t.Fatalf("transpile: %v", err)
	}
	base := trnServe(t, frag)

	good := func() map[string]any {
		return map[string]any{
			"iss": "https://idp.example.com", "aud": "orders-api", "sub": "svc-orders",
			"exp": time.Now().Add(time.Hour).Unix(), "scope": "orders.write", "level": 3,
			"internal": true, "groups": []string{"b", "a"},
		}
	}
	call := func(claims map[string]any, aud string) int {
		req, _ := http.NewRequest(http.MethodGet, base+"/orders/x", nil)
		req.Header.Set("Authorization", "Bearer "+authSignJWT(t, k, claims))
		if aud != "" {
			req.Header.Set("X-Expected-Aud", aud)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}

	if got := call(good(), "orders-api"); got == http.StatusUnauthorized {
		t.Fatalf("a token meeting every check got %d", got)
	}
	mutate := map[string]func(m map[string]any){
		"wrong sub":           func(m map[string]any) { m["sub"] = "admin" },
		"missing claim":       func(m map[string]any) { delete(m, "scope") },
		"wrong claim":         func(m map[string]any) { m["scope"] = "orders.read" },
		"number as string":    func(m map[string]any) { m["level"] = "3" },
		"wrong boolean":       func(m map[string]any) { m["internal"] = false },
		"array extra element": func(m map[string]any) { m["groups"] = []string{"a", "b", "c"} },
		"array as string":     func(m map[string]any) { m["groups"] = "a,b" },
		"wrong aud":           func(m map[string]any) { m["aud"] = "payments-api" },
	}
	for name, f := range mutate {
		c := good()
		f(c)
		if got := call(c, "orders-api"); got != http.StatusUnauthorized {
			t.Errorf("%s: got %d, want 401", name, got)
		}
	}
	if got := call(good(), ""); got != http.StatusUnauthorized {
		t.Errorf("unset Audience ref variable: got %d, want 401", got)
	}
}

// Literal Issuer and Audience still transpile as before.
func TestSecurity_AUTH03_LiteralIssuerAudienceStillWork(t *testing.T) {
	_, p := authRSA(t)
	out, err := authJWTBundle(t, authJWTPolicy(p, `<DisplayName>Check</DisplayName><Properties/><IgnoreUnresolvedVariables>false</IgnoreUnresolvedVariables><Issuer>https://idp.example.com</Issuer><Audience>orders-api</Audience>`))
	if err != nil {
		t.Fatalf("transpile: %v", err)
	}
	for _, want := range []string{"issuer https://idp.example.com", "audience orders-api"} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q:\n%s", want, out)
		}
	}
}

func TestSecurity_AUTH03_VerifyJWTClaimConstraintsAreNotDropped(t *testing.T) {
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
