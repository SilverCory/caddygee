package transpiler_test

import (
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
)

func TestEmitCaddyfile_VerifyGoogleIDToken(t *testing.T) {
	bundle, err := apigee.ParseBundle(testdataPath("integration", "verify_google_idtoken"))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", ListenAddress: ":2015"})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	for _, want := range []string{
		"verify_google_idtoken {",
		"policy_name VerifyCaller",
		"audience https://api.example.com",
		"allowed_emails allowed@example.com",
		"allowed_emails other-allowed@example.com",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("Caddyfile missing %q; got:\n%s", want, out)
		}
	}
}

func TestEmitCaddyfile_VerifyGoogleIDToken_NoAllowlist(t *testing.T) {
	bundle := &apigee.Bundle{
		Policies: map[string]apigee.Policy{
			"VerifyCaller": {
				Name: "VerifyCaller",
				Type: "VerifyGoogleIDToken",
				VerifyGoogleIDToken: &apigee.VerifyGoogleIDTokenPolicy{
					Audience: "https://api.example.com",
				},
			},
		},
		ProxyEndpoints: []apigee.ProxyEndpoint{{
			Name: "default",
			Flows: []apigee.Flow{{
				Name:      "F",
				Condition: `request.verb = "GET"`,
				Request:   apigee.StepList{Steps: []apigee.Step{{Name: "VerifyCaller"}}},
			}},
		}},
		TargetEndpoints: []apigee.TargetEndpoint{
			{Name: "default", HTTPTargetConnection: apigee.HTTPTargetConnection{URL: "https://backend.internal"}},
		},
	}
	_, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", ListenAddress: ":2015"})
	if err == nil || !strings.Contains(err.Error(), "AllowedEmails") {
		t.Fatalf("Emit without <AllowedEmails>: got err %v, want an error naming AllowedEmails", err)
	}
}
