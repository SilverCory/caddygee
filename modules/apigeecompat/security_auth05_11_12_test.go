package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

// --- AUTH-05 ---------------------------------------------------------------

func TestSecurity_AUTH05_AllowlistMatchesExactlyAndAnchored(t *testing.T) {
	for _, bad := range []string{"*", "*@", "@example.com", "a*@example.com", "*@*.example.com", "a@b@example.com", "a b@example.com"} {
		v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "https://gw.example.com", AllowedEmails: []string{bad}}
		if err := v.Provision(ZeroContext()); err == nil {
			t.Errorf("Provision accepted allowed_emails %q", bad)
		}
	}
	v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "https://gw.example.com",
		AllowedEmails: []string{"Caller@Example.com", "*@my-project.iam.gserviceaccount.com"}}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	cases := map[string]bool{
		"caller@example.com":                              true,
		"CALLER@example.COM":                              true,
		"svc@my-project.iam.gserviceaccount.com":          true,
		"SVC@My-Project.iam.gserviceaccount.com":          true,
		"other@example.com":                               false,
		"caller@example.com.evil.com":                     false,
		"svc@evil.my-project.iam.gserviceaccount.com":     false,
		"svc@my-project.iam.gserviceaccount.com.evil.com": false,
		"@my-project.iam.gserviceaccount.com":             false,
		"a@b@my-project.iam.gserviceaccount.com":          false,
		"":                                                false,
	}
	for email, want := range cases {
		if got := v.emailAllowed(email); got != want {
			t.Errorf("emailAllowed(%q) = %v, want %v", email, got, want)
		}
	}
}

// --- AUTH-11 ---------------------------------------------------------------

func TestSecurity_AUTH11_ForwardTokenIsExplicit(t *testing.T) {
	orig := googleIDTokenValidate
	defer func() { googleIDTokenValidate = orig }()
	googleIDTokenValidate = func(_ context.Context, token, _ string) (string, string, string, error) {
		return "caller@example.com", "1", "", nil
	}
	h, err := authParse(t, "verify_google_idtoken", "policy_name P\naudience https://gw.example.com\nallowed_emails caller@example.com\nforward_token")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	v := h.(*VerifyGoogleIDToken)
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if _, next, up := authServe(v, authBearer("caller-id-token")); !next || up != "Bearer caller-id-token" {
		t.Errorf("forward_token set, but the upstream saw Authorization %q", up)
	}
	if _, err := authParse(t, "verify_google_idtoken", "policy_name P\nforward_token yes"); err == nil {
		t.Error("forward_token accepted an argument")
	}
}

// --- AUTH-12 ---------------------------------------------------------------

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
func TestSecurity_AUTH12_APIKeyHeaderMustBeSingle(t *testing.T) {
	v := authAPIKeyVerifier(t)
	v.keyCache.Set(hashKey("good"), &apiKeyDoc{AppID: "app", Enabled: true})
	v.appCache.Set("app", &appDoc{Name: "app", Status: "approved", ProductIDs: []string{"p"}})
	v.productCache.Set("p", &productDoc{Name: "p", BasePaths: []string{"/x"}})

	if code, seen := authAPIKeyCall(v, "good"); code != http.StatusOK || len(seen) != 1 {
		t.Fatalf("single valid key: got %d, upstream saw %q", code, seen)
	}
	if code, seen := authAPIKeyCall(v, "good", "forged"); code != http.StatusUnauthorized || seen != nil {
		t.Errorf("two key values: got %d (upstream saw %q), want 401", code, seen)
	}
}
