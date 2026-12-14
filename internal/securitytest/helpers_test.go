package securitytest_test

import (
	"os"
	"path/filepath"
	"testing"
)

const supRoot = "../.."

func supRead(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(supRoot, rel))
	if err != nil {
		t.Fatalf("reading %s: %v", rel, err)
	}
	return string(b)
}
