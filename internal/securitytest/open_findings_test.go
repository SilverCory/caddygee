package securitytest

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var openCallRE = regexp.MustCompile(`securitytest\.Open\(\s*\w+\s*,\s*"([A-Z]+-\d+)"\s*\)`)

// TestOpenFindingsMatchReview checks that every securitytest.Open call names a
// finding in security-review/findings that is still open, so a fixed finding
// can't keep its test skipped. It logs every open skip for CI.
func TestOpenFindingsMatchReview(t *testing.T) {
	root := filepath.Join("..", "..")
	findings := filepath.Join(root, "security-review", "findings")
	if _, err := os.Stat(findings); err != nil {
		t.Skipf("no findings directory: %v", err)
	}

	open := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "_pending-tests") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, m := range openCallRE.FindAllStringSubmatch(string(b), -1) {
			rel, _ := filepath.Rel(root, path)
			open[m[1]] = append(open[m[1]], rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	ids := make([]string, 0, len(open))
	for id := range open {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		files, _ := filepath.Glob(filepath.Join(findings, id+"-*.md"))
		if len(files) != 1 {
			t.Errorf("%s: securitytest.Open in %v names no single finding file in security-review/findings", id, open[id])
			continue
		}
		b, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		status := ""
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "| Status |") {
				status = strings.TrimSpace(strings.Trim(strings.TrimPrefix(line, "| Status |"), "| "))
			}
		}
		if !strings.HasPrefix(status, "Open") && !strings.HasPrefix(status, "Duplicate") {
			t.Errorf("%s is %q but %v still skip its tests; remove securitytest.Open", id, status, open[id])
		}
		t.Logf("open: %s (%d test files)", id, len(open[id]))
	}
}
