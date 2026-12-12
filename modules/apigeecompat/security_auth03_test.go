package apigeecompat

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/go-jose/go-jose/v4"
)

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

// --- AUTH-03 ---------------------------------------------------------------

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
