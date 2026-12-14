package apigeecompat

import (
	"os"
	"testing"

	"caddygee/internal/dialguard"
)

// Test upstreams are httptest servers on loopback, which the dial guard
// refuses unless the test switch is on. Tests of the guard turn it off.
func TestMain(m *testing.M) {
	os.Setenv(dialguard.TestAllowLoopbackEnv, "1")
	os.Exit(m.Run())
}
