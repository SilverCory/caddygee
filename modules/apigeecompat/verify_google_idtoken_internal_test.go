package apigeecompat

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestSecurity_AUTH05_GoogleIDTokenRequiresAllowlist(t *testing.T) {
	v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "https://gateway.example.com"}
	if err := v.Provision(ZeroContext()); err == nil {
		t.Error("verify_google_idtoken provisioned with no allowed_emails: any Google account on the internet can mint a token for this audience and pass")
	}
}

func TestSecurity_AUTH11_VerifiedIDTokenIsNotForwardedUpstream(t *testing.T) {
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

// FuzzAUTH2EmailAllowlistAnchored: an email is allowed only if, lowercased, it
// equals an exact entry, or its domain is exactly a wildcard entry's domain and
// it has a non-empty local part.
func FuzzAUTH2EmailAllowlistAnchored(f *testing.F) {
	for _, s := range [][2]string{
		{"caller@example.com", "caller@example.com"},
		{"*@example.com", "a@example.com"},
		{"*@example.com", "a@sub.example.com"},
		{"*@example.com", "a@example.com.evil"},
		{"*@example.com", "@example.com"},
		{"*@example.com", "a@b@example.com"},
		{"Caller@Example.COM", "CALLER@example.com"},
		{"*@my-project.iam.gserviceaccount.com", "x@my-project.iam.gserviceaccount.com"},
		{"k@example.com", "K@example.com"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, entry, email string) {
		v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "a", AllowedEmails: []string{entry}}
		if v.Provision(ZeroContext()) != nil {
			return
		}
		if !v.emailAllowed(email) {
			return
		}
		e := strings.ToLower(strings.TrimSpace(entry))
		got := strings.ToLower(email)
		if e == got {
			return
		}
		local, domain, ok := strings.Cut(got, "@")
		if strings.HasPrefix(e, "*@") && ok && local != "" && domain == e[2:] {
			return
		}
		t.Fatalf("allowlist %q let in %q, which neither equals the entry nor sits at exactly its domain", entry, email)
	})
}
