// Package securitytest marks tests for security findings that are still open.
package securitytest

import (
	"os"
	"testing"
)

// RunOpenEnv, when set to any value, runs tests for open findings instead of
// skipping them, to show they still fail.
const RunOpenEnv = "CADDYGEE_SECURITY_RUN_OPEN"

// Open skips the test while the finding id in security-review/findings is
// open. Remove the call in the change that fixes the finding, so the test
// guards against it coming back.
func Open(t testing.TB, id string) {
	t.Helper()
	if id == "" {
		t.Fatal("securitytest.Open needs a finding ID")
	}
	if os.Getenv(RunOpenEnv) == "" {
		t.Skipf("open security finding %s (security-review/findings); set %s=1 to run", id, RunOpenEnv)
	}
}
