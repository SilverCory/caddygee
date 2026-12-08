package apigee_test

import (
	"path/filepath"
	"strings"
	"testing"

	"caddygee/internal/apigee"
)

func writeGoogleIDTokenBundle(t *testing.T, policyXML string) string {
	t.Helper()
	dir := t.TempDir()
	mustWriteFile(t, filepath.Join(dir, "apiproxy", "policies", "VerifyCaller.xml"), policyXML)
	return dir
}

func TestParseBundle_VerifyGoogleIDToken(t *testing.T) {
	dir := writeGoogleIDTokenBundle(t, `<VerifyGoogleIDToken name="VerifyCaller">
	<Audience> https://api.example.com </Audience>
	<AllowedEmails>
		<Email>a@example.com</Email>
		<Email>b@example.com</Email>
	</AllowedEmails>
</VerifyGoogleIDToken>`)

	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	pol := bundle.Policies["VerifyCaller"]
	if pol.Type != "VerifyGoogleIDToken" || pol.VerifyGoogleIDToken == nil {
		t.Fatalf("policy not parsed: %+v", pol)
	}
	if got := pol.VerifyGoogleIDToken.Audience; got != "https://api.example.com" {
		t.Errorf("audience: got %q", got)
	}
	got := pol.VerifyGoogleIDToken.AllowedEmails.Emails
	if len(got) != 2 || got[0] != "a@example.com" || got[1] != "b@example.com" {
		t.Errorf("emails: got %v", got)
	}
}

func TestParseBundle_VerifyGoogleIDToken_NoAllowedEmails(t *testing.T) {
	dir := writeGoogleIDTokenBundle(t, `<VerifyGoogleIDToken name="VerifyCaller">
	<Audience>https://api.example.com</Audience>
</VerifyGoogleIDToken>`)

	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if got := bundle.Policies["VerifyCaller"].VerifyGoogleIDToken.AllowedEmails.Emails; len(got) != 0 {
		t.Errorf("expected no emails, got %v", got)
	}
}

func TestParseBundle_VerifyGoogleIDToken_MissingAudience(t *testing.T) {
	for name, xml := range map[string]string{
		"absent": `<VerifyGoogleIDToken name="VerifyCaller"><AllowedEmails><Email>a@example.com</Email></AllowedEmails></VerifyGoogleIDToken>`,
		"blank":  `<VerifyGoogleIDToken name="VerifyCaller"><Audience>  </Audience></VerifyGoogleIDToken>`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := apigee.ParseBundle(writeGoogleIDTokenBundle(t, xml))
			if err == nil || !strings.Contains(err.Error(), "Audience") {
				t.Fatalf("expected Audience error, got %v", err)
			}
		})
	}
}
