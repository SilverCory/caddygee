package securitytest_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"caddygee/internal/securitytest"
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

func TestSecurity_SUP10_GovulncheckExceptionDoesNotCoverOtherModules(t *testing.T) {
	securitytest.Open(t, "SUP-10")
	sup2RequireTools(t, "bash", "jq")

	v3 := sup2VulnFinding{"GO-2026-6810", "github.com/go-jose/go-jose/v3", "v3.0.5", "ParseSigned"}
	if out, code := sup2RunGovulncheckGate(t, []sup2VulnFinding{v3}); code != 0 {
		t.Fatalf("harness check: the justified go-jose v3 finding should pass the gate, got exit %d:\n%s", code, out)
	}

	v4 := sup2VulnFinding{"GO-2026-6810", "github.com/go-jose/go-jose/v4", "v4.1.5", "ParseSigned"}
	out, code := sup2RunGovulncheckGate(t, []sup2VulnFinding{v3, v4})
	if code == 0 {
		t.Errorf("govulncheck gate passed a reachable GO-2026-6810 in go-jose v4 v4.1.5 (SUP-02's unauthenticated verify_jwt DoS) because the exception for go-jose v3 is keyed by OSV ID only; key exceptions by ID and module:\n%s", out)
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

// sup2OpenCallRE is the regex TestOpenFindingsMatchReview uses, read from its
// source so these checks test the real pattern.
func sup2OpenCallRE(tb testing.TB) *regexp.Regexp {
	tb.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(supRoot, "internal", "securitytest", "open_findings_test.go"), nil, 0)
	if err != nil {
		tb.Fatal(err)
	}
	var re *regexp.Regexp
	ast.Inspect(file, func(n ast.Node) bool {
		vs, ok := n.(*ast.ValueSpec)
		if !ok || len(vs.Names) != 1 || vs.Names[0].Name != "openCallRE" || len(vs.Values) != 1 {
			return true
		}
		call, ok := vs.Values[0].(*ast.CallExpr)
		if !ok || len(call.Args) != 1 {
			return false
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok {
			return false
		}
		s, err := strconv.Unquote(lit.Value)
		if err == nil {
			re, err = regexp.Compile(s)
		}
		if err != nil {
			tb.Fatalf("openCallRE: %v", err)
		}
		return false
	})
	if re == nil {
		tb.Fatal("openCallRE not found in open_findings_test.go")
	}
	return re
}

type sup2OpenCall struct {
	pos     string
	id      string // empty when the ID isn't a string literal
	snippet string
}

// sup2OpenCalls finds every call to securitytest.Open in a Go source file,
// whatever the import is named.
func sup2OpenCalls(fset *token.FileSet, file *ast.File, src []byte) []sup2OpenCall {
	local := ""
	for _, imp := range file.Imports {
		if p, _ := strconv.Unquote(imp.Path.Value); p == "caddygee/internal/securitytest" {
			local = "securitytest"
			if imp.Name != nil {
				local = imp.Name.Name
			}
		}
	}
	if local == "" {
		return nil
	}
	var calls []sup2OpenCall
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Open" {
			return true
		}
		if x, ok := sel.X.(*ast.Ident); !ok || x.Name != local {
			return true
		}
		c := sup2OpenCall{
			pos:     fset.Position(call.Pos()).String(),
			snippet: string(src[fset.Position(call.Pos()).Offset:fset.Position(call.End()).Offset]),
		}
		if len(call.Args) == 2 {
			if lit, ok := call.Args[1].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				c.id, _ = strconv.Unquote(lit.Value)
			}
		}
		calls = append(calls, c)
		return true
	})
	return calls
}

func TestSecurity_SUP11_OpenCallsNameFindingsLiterally(t *testing.T) {
	securitytest.Open(t, "SUP-11")
	re := sup2OpenCallRE(t)
	err := filepath.WalkDir(supRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "_pending-tests") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, src, 0)
		if err != nil {
			return nil
		}
		for _, c := range sup2OpenCalls(fset, file, src) {
			switch {
			case c.id == "":
				t.Errorf("%s: %s passes a non-literal finding ID, so TestOpenFindingsMatchReview can't see it and a fixed finding's test keeps skipping", c.pos, c.snippet)
			case !re.MatchString(c.snippet):
				t.Errorf("%s: %s is not matched by openCallRE, so TestOpenFindingsMatchReview doesn't check %s is still open", c.pos, c.snippet, c.id)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// FuzzSUPOpenCallAlwaysDetected holds: any gofmt-formatted securitytest.Open
// call with a literal finding ID is seen by TestOpenFindingsMatchReview's
// regex, so its finding's status is always checked.
func FuzzSUPOpenCallAlwaysDetected(f *testing.F) {
	securitytest.Open(f, "SUP-11")
	re := sup2OpenCallRE(f)
	f.Add("t", " ", "", false, uint16(5))
	f.Add("tb", "", "\n", true, uint16(11))
	f.Add("f", "\t", " ", true, uint16(1))
	f.Fuzz(func(t *testing.T, arg, sep1, sep2 string, multiline bool, n uint16) {
		if !token.IsIdentifier(arg) || strings.Trim(sep1+sep2, " \t\n") != "" {
			return
		}
		id := fmt.Sprintf("SRV-%02d", n%100)
		call := "securitytest.Open(" + arg + sep1 + "," + sep2 + strconv.Quote(id) + ")"
		if multiline {
			call = "securitytest.Open(\n" + arg + "," + sep1 + "\n" + strconv.Quote(id) + "," + sep2 + "\n)"
		}
		src := "package p\n\nimport \"caddygee/internal/securitytest\"\n\nfunc g(" + arg + " securitytest.TB) {\n" + call + "\n}\n"
		formatted, err := format.Source([]byte(src))
		if err != nil {
			return
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "p.go", formatted, 0)
		if err != nil {
			return
		}
		calls := sup2OpenCalls(fset, file, formatted)
		if len(calls) != 1 || calls[0].id != id {
			t.Fatalf("harness: expected one Open call for %s in:\n%s", id, formatted)
		}
		if !re.Match(formatted) {
			t.Fatalf("openCallRE misses this gofmt-formatted call, so %s's status is never checked:\n%s", id, formatted)
		}
	})
}

func TestSecurity_SUP11_FuzzMatrixMatchesTargets(t *testing.T) {
	var ci supWorkflow
	for _, w := range supWorkflows(t) {
		if filepath.Base(w.path) == "ci.yml" {
			ci = w
		}
	}
	fuzz := supJobs(ci)["fuzz"]
	if fuzz == nil {
		t.Fatal("ci.yml has no fuzz job")
	}
	strategy, _ := fuzz["strategy"].(map[string]any)
	matrix, _ := strategy["matrix"].(map[string]any)
	include, _ := matrix["include"].([]any)
	inMatrix := map[string]bool{}
	for _, e := range include {
		m, _ := e.(map[string]any)
		inMatrix[fmt.Sprintf("%v %v", m["pkg"], m["target"])] = true
	}

	inTree := map[string]bool{}
	err := filepath.WalkDir(supRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || strings.HasPrefix(d.Name(), "_") || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		if err != nil {
			return nil
		}
		for _, cg := range file.Comments {
			if strings.HasPrefix(cg.Text(), "go:build") || (len(cg.List) > 0 && strings.HasPrefix(cg.List[0].Text, "//go:build")) {
				// The fuzz job runs without build tags.
				return nil
			}
		}
		rel, _ := filepath.Rel(supRoot, filepath.Dir(path))
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Fuzz") {
				inTree["./"+filepath.ToSlash(rel)+" "+fn.Name.Name] = true
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	var missing, stale []string
	for k := range inTree {
		if !inMatrix[k] {
			missing = append(missing, k)
		}
	}
	for k := range inMatrix {
		if !inTree[k] {
			stale = append(stale, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	for _, k := range missing {
		t.Errorf("fuzz target %s is not in ci.yml's fuzz matrix, so CI only runs its seeds", k)
	}
	for _, k := range stale {
		t.Errorf("ci.yml fuzz matrix entry %s names no fuzz target; `go test -fuzz` would pass without fuzzing anything", k)
	}

	guarded := false
	for _, s := range supSteps(fuzz) {
		run, _ := s["run"].(string)
		if strings.Contains(run, "-fuzz") && (strings.Contains(run, "no fuzz tests") || strings.Contains(run, "-list")) {
			guarded = true
		}
	}
	if !guarded {
		t.Error("ci.yml fuzz step passes when its target doesn't exist (`testing: warning: no fuzz tests to fuzz`, exit 0); fail on that output or check with `go test -list` first")
	}
}

var sup2PipedGoTest = regexp.MustCompile(`go test[^\n]*[^|]\|[^|]`)

func TestSecurity_SUP11_FindingsJobFailsOnTestFailure(t *testing.T) {
	for _, w := range supWorkflows(t) {
		for name, job := range supJobs(w) {
			for i, s := range supSteps(job) {
				run, _ := s["run"].(string)
				shell, _ := s["shell"].(string)
				if !sup2PipedGoTest.MatchString(run) {
					continue
				}
				if shell != "bash" && !strings.Contains(run, "pipefail") {
					t.Errorf("%s job %q step %d (%v): pipes `go test` without pipefail; GitHub's default `bash -e` takes the last command's status, so the step passes when the tests fail. Add `shell: bash`", w.path, name, i, s["name"])
				}
			}
		}
	}
}

var sup2DigestPinned = regexp.MustCompile(`@sha256:[0-9a-f]{64}\b`)

func TestSecurity_SUP12_BuildFrontendAndBuilderPinned(t *testing.T) {
	securitytest.Open(t, "SUP-12")
	for _, df := range []string{"Dockerfile", "Dockerfile.test"} {
		for _, line := range strings.Split(supRead(t, df), "\n") {
			l := strings.ToLower(strings.TrimSpace(line))
			if strings.HasPrefix(l, "#") && strings.HasPrefix(strings.TrimSpace(strings.TrimPrefix(l, "#")), "syntax=") && !sup2DigestPinned.MatchString(line) {
				t.Errorf("%s: %q pulls the BuildKit frontend that runs the whole build by a mutable tag; pin it by digest or remove it", df, strings.TrimSpace(line))
			}
		}
	}

	for _, w := range supWorkflows(t) {
		for name, job := range supJobs(w) {
			for _, s := range supSteps(job) {
				uses, _ := s["uses"].(string)
				if !strings.HasPrefix(uses, "docker/setup-buildx-action@") {
					continue
				}
				with, _ := s["with"].(map[string]any)
				opts := fmt.Sprint(with["driver-opts"])
				if fmt.Sprint(with["driver"]) != "docker" && !(strings.Contains(opts, "image=") && sup2DigestPinned.MatchString(opts)) {
					t.Errorf("%s job %q: setup-buildx-action starts BuildKit from the mutable moby/buildkit:buildx-stable-1 tag; set driver-opts: image=moby/buildkit:<version>@sha256:<digest>", w.path, name)
				}
			}
		}
	}

	m := regexp.MustCompile(`(?m)^toolchain\s+go(\S+)`).FindStringSubmatch(supRead(t, "go.mod"))
	if m == nil {
		t.Fatal("go.mod has no toolchain line")
	}
	for _, st := range supDockerStages(t, "Dockerfile") {
		if !strings.HasPrefix(st.from, "golang:") {
			continue
		}
		setsToolchain := false
		for _, l := range st.lines {
			if regexp.MustCompile(`^(?i)ENV\s+GOTOOLCHAIN[=\s]`).MatchString(l) {
				setsToolchain = true
			}
		}
		if !setsToolchain && !strings.HasPrefix(strings.TrimPrefix(st.from, "golang:"), m[1]+"-") {
			t.Errorf("Dockerfile: builder FROM %s has GOTOOLCHAIN=local, so it ignores go.mod's toolchain go%s and the image can ship a stdlib govulncheck never checked; use golang:%s-… or set ENV GOTOOLCHAIN", st.from, m[1], m[1])
		}
	}
}

func TestSecurity_SUP12_ReleasePublishesTestedImage(t *testing.T) {
	securitytest.Open(t, "SUP-12")
	for _, w := range supWorkflows(t) {
		for name, job := range supJobs(w) {
			if !supImagePushJob(job) {
				continue
			}
			tested := false
			for _, s := range supSteps(job) {
				run, _ := s["run"].(string)
				env := fmt.Sprint(s["env"])
				if strings.Contains(run, "TestImageE2E") && (strings.Contains(run, "CADDYGEE_E2E_IMAGE") || strings.Contains(env, "CADDYGEE_E2E_IMAGE")) {
					tested = true
				}
			}
			if !tested {
				t.Errorf("%s job %q builds the image again and publishes it, but TestImageE2E ran against a different build; test the exact image (CADDYGEE_E2E_IMAGE) and publish that digest", w.path, name)
			}
		}
	}
}

func TestSecurity_SUP13_CloudBuildDeployIsGatedOrRemoved(t *testing.T) {
	securitytest.Open(t, "SUP-13")
	raw, err := os.ReadFile(filepath.Join(supRoot, "cloudbuild.yaml"))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	var cb struct {
		Steps []struct {
			Name       string   `yaml:"name"`
			ID         string   `yaml:"id"`
			Entrypoint string   `yaml:"entrypoint"`
			Args       []string `yaml:"args"`
			Script     string   `yaml:"script"`
		} `yaml:"steps"`
		Images []string `yaml:"images"`
	}
	if err := yaml.Unmarshal(raw, &cb); err != nil {
		t.Fatalf("cloudbuild.yaml: %v", err)
	}
	deploys, builds := false, false
	var all strings.Builder
	for _, s := range cb.Steps {
		line := s.Entrypoint + " " + strings.Join(s.Args, " ") + " " + s.Script
		all.WriteString(line + "\n")
		if strings.Contains(line, "run deploy") || strings.Contains(line, "run services replace") {
			deploys = true
		}
		if len(s.Args) > 0 && s.Args[0] == "build" {
			builds = true
		}
	}
	if !deploys || !builds {
		return
	}
	text := all.String()
	if !strings.Contains(text, "govulncheck") {
		t.Error("cloudbuild.yaml builds and deploys to Cloud Run without running govulncheck")
	}
	if !strings.Contains(text, "integration") {
		t.Error("cloudbuild.yaml builds and deploys to Cloud Run without the integration and Firestore-backed security tests")
	}
	for _, img := range cb.Images {
		if strings.HasSuffix(img, ":latest") {
			t.Errorf("cloudbuild.yaml pushes the mutable tag %s, which SUP-04 removed from the release path", img)
		}
	}
}

var sup2FloatingSemver = regexp.MustCompile(`pattern=\{\{major\}\}(\.\{\{minor\}\})?[,\s]`)

func TestSecurity_SUP14_NoFloatingTagsAndStrictVerification(t *testing.T) {
	securitytest.Open(t, "SUP-14")
	for _, w := range supWorkflows(t) {
		for _, m := range sup2FloatingSemver.FindAllString(w.raw, -1) {
			t.Errorf("%s: publishes floating tag %q, which moves on every release like latest", w.path, strings.TrimSpace(strings.TrimSuffix(m, ",")))
		}
	}
	for _, doc := range []string{"README.md", "docs/infrastructure.md", "docs/deploying-a-proxy.md", "SECURITY.md"} {
		for i, line := range strings.Split(supRead(t, doc), "\n") {
			if !strings.Contains(line, "gh attestation verify") {
				continue
			}
			cmd := line[strings.Index(line, "gh attestation verify"):]
			if end := strings.IndexByte(cmd, '`'); end >= 0 {
				cmd = cmd[:end]
			}
			if !strings.Contains(cmd, "--signer-workflow") || !strings.Contains(cmd, "--source-ref") {
				t.Errorf("%s:%d: `%s` without --signer-workflow and --source-ref accepts an attestation from any workflow, branch or repository of the owner", doc, i+1, strings.TrimSpace(cmd))
			}
		}
	}
}
