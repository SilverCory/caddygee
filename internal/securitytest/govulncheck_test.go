package securitytest_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// sup2RequireTools skips locally when a tool the CI runners have is missing,
// but fails in CI so the check can't silently stop running there.
func sup2RequireTools(tb testing.TB, tools ...string) {
	tb.Helper()
	for _, tool := range tools {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("CI") != "" {
				tb.Fatalf("%s is required in CI: %v", tool, err)
			}
			tb.Skipf("%s not installed: %v", tool, err)
		}
	}
}

type sup2VulnFinding struct {
	osv, module, version, function string
}

// sup2RunGovulncheckGate runs the real .github/scripts/govulncheck.sh with a
// stub `go` that answers `go run govulncheck` with the given findings.
func sup2RunGovulncheckGate(tb testing.TB, findings []sup2VulnFinding) (string, int) {
	tb.Helper()
	dir := tb.TempDir()
	var stream strings.Builder
	stream.WriteString(`{"config":{"protocol_version":"v1.0.0","scanner_name":"govulncheck"}}` + "\n")
	for _, f := range findings {
		b, err := json.Marshal(map[string]any{"finding": map[string]any{
			"osv": f.osv,
			"trace": []map[string]any{{
				"module": f.module, "version": f.version,
				"package": f.module + "/jwt", "function": f.function,
			}},
		}})
		if err != nil {
			tb.Fatal(err)
		}
		stream.Write(b)
		stream.WriteString("\n")
	}
	jsonPath := filepath.Join(dir, "govulncheck.json")
	if err := os.WriteFile(jsonPath, []byte(stream.String()), 0o600); err != nil {
		tb.Fatal(err)
	}
	stub := "#!/bin/sh\n[ \"$1\" = run ] || { echo \"stub go: unexpected $*\" >&2; exit 1; }\ncat \"$SUP2_GOVULNCHECK_JSON\"\n"
	if err := os.WriteFile(filepath.Join(dir, "go"), []byte(stub), 0o700); err != nil {
		tb.Fatal(err)
	}
	cmd := exec.Command("bash", filepath.Join(".github", "scripts", "govulncheck.sh"))
	cmd.Dir = supRoot
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"), "SUP2_GOVULNCHECK_JSON="+jsonPath)
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return string(out), 0
	case errors.As(err, &exitErr):
		return string(out), exitErr.ExitCode()
	default:
		tb.Fatalf("running govulncheck.sh: %v\n%s", err, out)
		return "", -1
	}
}

// FuzzSUPGovulncheckGateFailsOnUnlistedID holds: a reachable finding whose OSV
// ID isn't in .github/govulncheck-exceptions always fails the gate, whatever
// module, version or function it names.
func FuzzSUPGovulncheckGateFailsOnUnlistedID(f *testing.F) {
	sup2RequireTools(f, "bash", "jq")
	exceptions, err := os.ReadFile(filepath.Join(supRoot, ".github", "govulncheck-exceptions"))
	if err != nil {
		f.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, line := range strings.Split(string(exceptions), "\n") {
		if m := regexp.MustCompile(`^GO-\d+-\d+`).FindString(line); m != "" {
			allowed[m] = true
		}
	}
	f.Add(uint16(2026), uint16(6814), "github.com/go-jose/go-jose/v3", "v3.0.5", "ParseSigned")
	f.Add(uint16(2026), uint16(6810), "github.com/go-jose/go-jose/v3", "v3.0.5", "ParseSigned")
	f.Add(uint16(2025), uint16(3487), "golang.org/x/net", "v0.65.0", "Parse")
	f.Add(uint16(2026), uint16(681), "stdlib", "go1.26.12", "net/http.(*conn).serve")
	f.Add(uint16(2026), uint16(9999), "github.com/x/y\n GO-2026-6810", "v1\t", "F $(id) `x`")
	f.Fuzz(func(t *testing.T, year, num uint16, module, version, function string) {
		id := fmt.Sprintf("GO-%04d-%04d", year, num)
		if allowed[id] || function == "" {
			return
		}
		justified := sup2VulnFinding{"GO-2026-6810", "github.com/go-jose/go-jose/v3", "v3.0.5", "ParseSigned"}
		out, code := sup2RunGovulncheckGate(t, []sup2VulnFinding{justified, {id, module, version, function}})
		if code == 0 {
			t.Fatalf("govulncheck gate passed unlisted reachable %s in %q %q:\n%s", id, module, version, out)
		}
	})
}
