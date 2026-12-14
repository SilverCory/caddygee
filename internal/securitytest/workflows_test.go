package securitytest_test

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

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

type supWorkflow struct {
	path string
	raw  string
	doc  map[string]any
}

func supWorkflows(t *testing.T) []supWorkflow {
	t.Helper()
	var paths []string
	for _, pat := range []string{"*.yml", "*.yaml"} {
		m, _ := filepath.Glob(filepath.Join(supRoot, ".github", "workflows", pat))
		paths = append(paths, m...)
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		t.Fatal("no workflows found under .github/workflows")
	}
	var out []supWorkflow
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(b, &doc); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		rel, _ := filepath.Rel(supRoot, p)
		out = append(out, supWorkflow{path: rel, raw: string(b), doc: doc})
	}
	return out
}

func supJobs(w supWorkflow) map[string]map[string]any {
	out := map[string]map[string]any{}
	jobs, _ := w.doc["jobs"].(map[string]any)
	for name, j := range jobs {
		if m, ok := j.(map[string]any); ok {
			out[name] = m
		}
	}
	return out
}

func supSteps(job map[string]any) []map[string]any {
	var out []map[string]any
	steps, _ := job["steps"].([]any)
	for _, s := range steps {
		if m, ok := s.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

var supSHARef = regexp.MustCompile(`^[^@\s]+@[0-9a-f]{40}$`)

func TestSecurity_SUP04_ActionsPinnedToCommitSHA(t *testing.T) {
	for _, w := range supWorkflows(t) {
		for jobName, job := range supJobs(w) {
			if uses, ok := job["uses"].(string); ok && !strings.HasPrefix(uses, "./") && !supSHARef.MatchString(uses) {
				t.Errorf("%s job %q: reusable workflow %q is not pinned to a full commit SHA", w.path, jobName, uses)
			}
			for _, s := range supSteps(job) {
				uses, ok := s["uses"].(string)
				if !ok || strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://") && strings.Contains(uses, "@sha256:") {
					continue
				}
				if !supSHARef.MatchString(uses) {
					t.Errorf("%s job %q: action %q is pinned to a mutable ref; pin it to a 40-char commit SHA", w.path, jobName, uses)
				}
			}
		}
	}
}

// supImagePushJob reports whether a job pushes a container image, the only
// kind of job that may hold packages/id-token/attestations write.
func supImagePushJob(job map[string]any) bool {
	for _, s := range supSteps(job) {
		uses, _ := s["uses"].(string)
		with, _ := s["with"].(map[string]any)
		if strings.HasPrefix(uses, "docker/build-push-action@") && fmt.Sprint(with["push"]) == "true" {
			return true
		}
	}
	return false
}

func supCheckPerms(t *testing.T, where string, perms any, allowWrite func(scope string) bool) {
	t.Helper()
	switch p := perms.(type) {
	case nil:
		t.Errorf("%s: no explicit permissions block; the token gets the repository default", where)
	case string:
		t.Errorf("%s: permissions %q is not least-privilege; list scopes explicitly", where, p)
	case map[string]any:
		for scope, level := range p {
			if fmt.Sprint(level) == "write" && !allowWrite(scope) {
				t.Errorf("%s: grants %s: write, which this scope does not need", where, scope)
			}
		}
	default:
		t.Errorf("%s: unrecognised permissions value %v", where, perms)
	}
}

func TestSecurity_SUP04_WorkflowAndJobPermissionsLeastPrivilege(t *testing.T) {
	for _, w := range supWorkflows(t) {
		// Workflow level: write scopes would leak into every job.
		supCheckPerms(t, w.path+" (workflow level)", w.doc["permissions"], func(string) bool { return false })
		for name, job := range supJobs(w) {
			pushes := supImagePushJob(job)
			supCheckPerms(t, fmt.Sprintf("%s job %q", w.path, name), job["permissions"], func(scope string) bool {
				switch scope {
				case "packages", "id-token", "attestations":
					return pushes
				case "contents":
					// Writing tags/releases must not share a job with image pushes.
					return !pushes
				}
				return false
			})
		}
	}
}

func TestSecurity_SUP04_NoPullRequestTarget(t *testing.T) {
	for _, w := range supWorkflows(t) {
		on := w.doc["on"]
		if on == nil {
			// yaml.v3 decodes a bare `on:` key as the bool true.
			on = w.doc["true"]
		}
		var events []string
		switch o := on.(type) {
		case string:
			events = []string{o}
		case []any:
			for _, e := range o {
				events = append(events, fmt.Sprint(e))
			}
		case map[string]any:
			for e := range o {
				events = append(events, e)
			}
		}
		for _, e := range events {
			if e == "pull_request_target" {
				t.Errorf("%s: triggers on %s, which runs with secrets and a write token in the context of untrusted PR code", w.path, e)
			}
		}
	}
}

var supUntrustedExpr = regexp.MustCompile(`\$\{\{[^}]*\b(github\.event\.|github\.head_ref|inputs\.)[^}]*\}\}`)

func TestSecurity_SUP04_NoUntrustedExpressionsInRunScripts(t *testing.T) {
	for _, w := range supWorkflows(t) {
		for name, job := range supJobs(w) {
			for i, s := range supSteps(job) {
				run, _ := s["run"].(string)
				if m := supUntrustedExpr.FindString(run); m != "" {
					t.Errorf("%s job %q step %d: %s is interpolated into a shell script; pass it through env: instead", w.path, name, i, m)
				}
			}
		}
	}
}

func TestSecurity_SUP04_ImagePublishedWithProvenanceAndSBOM(t *testing.T) {
	found := false
	for _, w := range supWorkflows(t) {
		for name, job := range supJobs(w) {
			if !supImagePushJob(job) {
				continue
			}
			found = true
			signed := false
			for _, s := range supSteps(job) {
				uses, _ := s["uses"].(string)
				run, _ := s["run"].(string)
				with, _ := s["with"].(map[string]any)
				if strings.HasPrefix(uses, "docker/build-push-action@") {
					if fmt.Sprint(with["provenance"]) != "mode=max" {
						t.Errorf("%s job %q: build-push-action without provenance: mode=max", w.path, name)
					}
					if fmt.Sprint(with["sbom"]) != "true" {
						t.Errorf("%s job %q: build-push-action without sbom: true", w.path, name)
					}
				}
				if strings.HasPrefix(uses, "actions/attest-build-provenance@") || strings.HasPrefix(uses, "sigstore/cosign-installer@") || strings.Contains(run, "cosign sign") {
					signed = true
				}
			}
			if !signed {
				t.Errorf("%s job %q: pushed image is not signed or attested", w.path, name)
			}
			if strings.Contains(w.raw, "type=raw,value=latest") {
				t.Errorf("%s: docker metadata pushes a mutable latest tag that deployments follow", w.path)
			}
		}
	}
	if !found {
		t.Skip("no image-push job found")
	}
}

// supJobRunsTests reports whether a job runs the Go test suite or calls the CI workflow.
func supJobRunsTests(job map[string]any) bool {
	if uses, _ := job["uses"].(string); strings.HasPrefix(uses, "./.github/workflows/ci.y") {
		return true
	}
	for _, s := range supSteps(job) {
		if run, _ := s["run"].(string); strings.Contains(run, "go test") {
			return true
		}
	}
	return false
}

func supNeeds(job map[string]any) []string {
	switch n := job["needs"].(type) {
	case string:
		return []string{n}
	case []any:
		var out []string
		for _, v := range n {
			out = append(out, fmt.Sprint(v))
		}
		return out
	}
	return nil
}

func TestSecurity_SUP09_ReleaseGatedOnTestsAndSerialised(t *testing.T) {
	for _, w := range supWorkflows(t) {
		jobs := supJobs(w)
		for name, job := range jobs {
			if !supImagePushJob(job) {
				continue
			}
			seen := map[string]bool{}
			var gated func(string) bool
			gated = func(n string) bool {
				if seen[n] {
					return false
				}
				seen[n] = true
				j := jobs[n]
				if j == nil {
					return false
				}
				if supJobRunsTests(j) {
					return true
				}
				for _, dep := range supNeeds(j) {
					if gated(dep) {
						return true
					}
				}
				return false
			}
			if !gated(name) {
				t.Errorf("%s job %q publishes an image without depending on a job that runs the test suite; a commit that fails CI (including security tests) is still released", w.path, name)
			}
			conc, _ := w.doc["concurrency"].(map[string]any)
			if w.doc["concurrency"] == nil || (conc != nil && fmt.Sprint(conc["cancel-in-progress"]) == "true") {
				t.Errorf("%s: no non-cancelling concurrency group; overlapping releases can push latest/semver tags out of order", w.path)
			}
		}
	}
}
