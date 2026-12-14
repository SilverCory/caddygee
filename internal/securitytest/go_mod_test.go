package securitytest_test

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// supMinToolchain is the oldest Go release without known reachable stdlib vulns (see SUP-03).
const supMinToolchain = "1.26.12"

func TestSecurity_SUP03_GoModToolchainAtLeastPatched(t *testing.T) {
	m := regexp.MustCompile(`(?m)^toolchain\s+go(\S+)`).FindStringSubmatch(supRead(t, "go.mod"))
	if m == nil {
		t.Fatalf("go.mod has no toolchain line; CI's setup-go installs the bare `go` version, which lacks stdlib security fixes (want >= go%s)", supMinToolchain)
	}
	if supVersionLess(m[1], supMinToolchain) {
		t.Errorf("go.mod toolchain go%s is older than go%s, which fixes reachable net/http vulnerabilities", m[1], supMinToolchain)
	}
}

func TestSecurity_SUP03_DependenciesAtLeastFixedVersions(t *testing.T) {
	minimums := map[string]string{
		"github.com/go-jose/go-jose/v4":   "v4.1.6",  // GO-2026-6810
		"golang.org/x/net":                "v0.64.0", // GO-2026-7051, GO-2026-7052
		"github.com/klauspost/compress":   "v1.20.2", // GO-2026-6865
		"go.opentelemetry.io/otel":        "v1.47.0", // GO-2026-6975
		"go.opentelemetry.io/otel/sdk":    "v1.47.0", // GO-2026-6974
		"go.opentelemetry.io/otel/trace":  "v1.47.0", // GO-2026-6974
		"github.com/caddyserver/caddy/v2": "v2.11.5", // last Caddy advisory, GO-2026-6874
	}
	gomod := supRead(t, "go.mod")
	for mod, min := range minimums {
		m := regexp.MustCompile(`(?m)^\s*(?:require\s+)?` + regexp.QuoteMeta(mod) + `\s+(v\S+)`).FindStringSubmatch(gomod)
		if m == nil {
			continue
		}
		if supVersionLess(m[1], min) {
			t.Errorf("go.mod: %s %s is below %s, which fixes a reachable vulnerability", mod, m[1], min)
		}
	}
}

func supVersionLess(a, b string) bool {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(strings.SplitN(pa[i], "-", 2)[0])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(strings.SplitN(pb[i], "-", 2)[0])
		}
		if x != y {
			return x < y
		}
	}
	return false
}
