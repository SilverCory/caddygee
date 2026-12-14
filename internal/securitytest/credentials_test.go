package securitytest_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	supCredName = regexp.MustCompile(`(?i)(^|/)(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)|.*\.(pem|key|p12|pfx|jks|keystore|tfstate|tfstate\.backup)|.*(credentials|service[-_]?account|sa[-_]key|adc)[^/]*\.json|\.npmrc|\.netrc|\.git-credentials)$`)
	supCredBody = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----|"type"\s*:\s*"service_account"|"private_key_id"\s*:|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16}`)
)

func TestNoCredentialFilesTracked(t *testing.T) {
	cmd := exec.Command("git", "ls-files", "-z")
	cmd.Dir = supRoot
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("git ls-files unavailable: %v", err)
	}
	for _, f := range bytes.Split(out, []byte{0}) {
		name := string(f)
		if name == "" || strings.HasPrefix(name, "security-review/") {
			continue
		}
		if supCredName.MatchString(name) {
			t.Errorf("%s: tracked file looks like a credential", name)
			continue
		}
		b, err := os.ReadFile(filepath.Join(supRoot, name))
		if err != nil || len(b) > 2<<20 || bytes.IndexByte(b, 0) >= 0 {
			continue
		}
		if m := supCredBody.Find(b); m != nil {
			t.Errorf("%s: tracked file contains credential material (%q)", name, m)
		}
	}
}
