package securitytest_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Finding IDs appear as AUTH-12 in prose and AUTH12 in Go test names.
var findingRefRE = regexp.MustCompile(`(KNOWN|AUTH|CLI|POL|SRV|SUP|SYS|TRN|XC)-?(\d{2,3})`)

// TestFindingReferencesArePublished fails when the repository names a finding
// that has no file in security-review/findings. Open findings are kept in
// private security advisories until they're fixed, so a reference to one in
// public code or docs discloses it.
func TestFindingReferencesArePublished(t *testing.T) {
	root := filepath.Join("..", "..")
	published := map[string]bool{}
	files, err := filepath.Glob(filepath.Join(root, "security-review", "findings", "*.md"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no findings in security-review/findings: %v", err)
	}
	for _, f := range files {
		if ids := findingRefs(filepath.Base(f)); len(ids) > 0 {
			published[ids[0]] = true
		}
	}

	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--cached", "--others", "--exclude-standard").Output()
	if err != nil {
		t.Skipf("git ls-files: %v", err)
	}
	unpublished := map[string][]string{}
	for _, path := range strings.Split(strings.TrimRight(string(out), "\x00"), "\x00") {
		b, err := os.ReadFile(filepath.Join(root, path))
		if err != nil || strings.ContainsRune(string(b[:min(len(b), 512)]), 0) {
			continue
		}
		for i, line := range strings.Split(string(b), "\n") {
			for _, id := range findingRefs(line) {
				if !published[id] {
					unpublished[id] = append(unpublished[id], path+":"+strconv.Itoa(i+1))
				}
			}
		}
	}
	ids := make([]string, 0, len(unpublished))
	for id := range unpublished {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		t.Errorf("%s has no file in security-review/findings but is named at %s", id, strings.Join(unpublished[id], ", "))
	}
}

// findingRefs returns the finding IDs in s. An ID may follow "_", as in
// TestSecurity_SRV12_, but not a letter or digit, and isn't followed by a digit.
func findingRefs(s string) []string {
	var ids []string
	for _, m := range findingRefRE.FindAllStringSubmatchIndex(s, -1) {
		if m[0] > 0 && isAlnum(s[m[0]-1]) {
			continue
		}
		if m[1] < len(s) && s[m[1]] >= '0' && s[m[1]] <= '9' {
			continue
		}
		ids = append(ids, s[m[2]:m[3]]+"-"+s[m[4]:m[5]])
	}
	return ids
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
