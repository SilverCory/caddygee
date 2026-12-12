package securitytest_test

import (
	"bufio"
	"bytes"
	"fmt"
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

const supRoot = "../.."

func supRead(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(supRoot, rel))
	if err != nil {
		t.Fatalf("reading %s: %v", rel, err)
	}
	return string(b)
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
	securitytest.Open(t, "SUP-04")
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
	securitytest.Open(t, "SUP-04")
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
	securitytest.Open(t, "SUP-04")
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

type supStage struct {
	from  string
	lines []string
}

func supDockerStages(t *testing.T, rel string) []supStage {
	t.Helper()
	var stages []supStage
	sc := bufio.NewScanner(strings.NewReader(supRead(t, rel)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if strings.EqualFold(fields[0], "FROM") {
			img := ""
			for _, f := range fields[1:] {
				if !strings.HasPrefix(f, "--") {
					img = f
					break
				}
			}
			stages = append(stages, supStage{from: img})
			continue
		}
		if len(stages) > 0 {
			stages[len(stages)-1].lines = append(stages[len(stages)-1].lines, line)
		}
	}
	if len(stages) == 0 {
		t.Fatalf("%s: no FROM lines", rel)
	}
	return stages
}

var supDigestRef = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

func TestSecurity_SUP05_BaseImagesPinnedByDigest(t *testing.T) {
	securitytest.Open(t, "SUP-05")
	for _, df := range []string{"Dockerfile", "Dockerfile.test"} {
		stageNames := map[string]bool{}
		for _, line := range strings.Split(supRead(t, df), "\n") {
			fs := strings.Fields(line)
			if len(fs) >= 4 && strings.EqualFold(fs[0], "FROM") && strings.EqualFold(fs[len(fs)-2], "AS") {
				stageNames[fs[len(fs)-1]] = true
			}
		}
		for _, st := range supDockerStages(t, df) {
			if !stageNames[st.from] && st.from != "scratch" && !supDigestRef.MatchString(st.from) {
				t.Errorf("%s: FROM %s is a mutable tag; pin it as image:tag@sha256:<digest>", df, st.from)
			}
		}
	}
	var cb struct {
		Steps []struct {
			Name string `yaml:"name"`
			ID   string `yaml:"id"`
		} `yaml:"steps"`
	}
	if err := yaml.Unmarshal([]byte(supRead(t, "cloudbuild.yaml")), &cb); err != nil {
		t.Fatalf("cloudbuild.yaml: %v", err)
	}
	for _, s := range cb.Steps {
		if !supDigestRef.MatchString(s.Name) {
			t.Errorf("cloudbuild.yaml: step %q image %s is not pinned by digest", s.ID, s.Name)
		}
	}
}

// supAlpineEOL is the newest Alpine branch past end of support; bump it as branches expire.
const supAlpineEOL = 21

func TestSecurity_SUP05_RuntimeBaseImageSupported(t *testing.T) {
	securitytest.Open(t, "SUP-05")
	stages := supDockerStages(t, "Dockerfile")
	final := stages[len(stages)-1].from
	m := regexp.MustCompile(`^alpine:3\.(\d+)`).FindStringSubmatch(final)
	if m == nil {
		return
	}
	if minor, _ := strconv.Atoi(m[1]); minor <= supAlpineEOL {
		t.Errorf("Dockerfile: runtime stage FROM %s is an end-of-life Alpine branch (<= 3.%d); move to a supported or distroless base", final, supAlpineEOL)
	}
}

func TestSecurity_SUP06_FinalImageRunsAsNonRoot(t *testing.T) {
	stages := supDockerStages(t, "Dockerfile")
	final := stages[len(stages)-1]
	user := ""
	for _, l := range final.lines {
		fs := strings.Fields(l)
		if len(fs) >= 2 && strings.EqualFold(fs[0], "USER") {
			user = fs[1]
		}
	}
	if strings.HasSuffix(final.from, ":nonroot") || strings.Contains(final.from, ":nonroot@") {
		if user == "" {
			return
		}
	}
	u := strings.SplitN(user, ":", 2)[0]
	if u == "" || u == "root" || u == "0" {
		t.Errorf("Dockerfile: final stage runs as %q; it must set a non-root USER", user)
	}
}

func TestSecurity_SUP06_DeployPortNotExposedOrBoundToAllInterfaces(t *testing.T) {
	securitytest.Open(t, "SUP-06")
	stages := supDockerStages(t, "Dockerfile")
	for _, l := range stages[len(stages)-1].lines {
		fs := strings.Fields(l)
		if len(fs) >= 2 && strings.EqualFold(fs[0], "EXPOSE") {
			for _, p := range fs[1:] {
				if strings.SplitN(p, "/", 2)[0] == "9090" {
					t.Errorf("Dockerfile: EXPOSE 9090 publishes the deploy server, which must only be reached through Caddy")
				}
			}
		}
	}
	wildcard := regexp.MustCompile(`(ListenAndServe|net\.Listen)\([^)]*("0\.0\.0\.0:|":"\s*\+|"\[::\]:|"tcp",\s*":)`)
	files, _ := filepath.Glob(filepath.Join(supRoot, "cmd", "caddygee-server", "*.go"))
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, _ := os.ReadFile(f)
		for i, line := range strings.Split(string(b), "\n") {
			if wildcard.MatchString(line) {
				rel, _ := filepath.Rel(supRoot, f)
				t.Errorf("%s:%d: deploy server binds all interfaces (%s); bind 127.0.0.1", rel, i+1, strings.TrimSpace(line))
			}
		}
	}
}

func TestSecurity_SUP06_RuntimeImageHasNoUnneededBinaries(t *testing.T) {
	securitytest.Open(t, "SUP-06")
	stages := supDockerStages(t, "Dockerfile")
	for _, l := range stages[len(stages)-1].lines {
		if strings.HasPrefix(strings.ToUpper(l), "COPY") && strings.Contains(l, "caddygee-cli") {
			t.Errorf("Dockerfile: runtime image ships caddygee-cli, which the gateway never runs: %s", l)
		}
	}
	if strings.HasPrefix(stages[len(stages)-1].from, "alpine") {
		t.Errorf("Dockerfile: runtime stage is %s, which ships sh, wget, nc and apk; use a distroless/static base", stages[len(stages)-1].from)
	}
}

// supMinToolchain is the oldest Go release without known reachable stdlib vulns (see SUP-03).
const supMinToolchain = "1.26.12"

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

func TestSecurity_SUP03_GoModToolchainAtLeastPatched(t *testing.T) {
	securitytest.Open(t, "SUP-03")
	m := regexp.MustCompile(`(?m)^toolchain\s+go(\S+)`).FindStringSubmatch(supRead(t, "go.mod"))
	if m == nil {
		t.Fatalf("go.mod has no toolchain line; CI's setup-go installs the bare `go` version, which lacks stdlib security fixes (want >= go%s)", supMinToolchain)
	}
	if supVersionLess(m[1], supMinToolchain) {
		t.Errorf("go.mod toolchain go%s is older than go%s, which fixes reachable net/http vulnerabilities", m[1], supMinToolchain)
	}
}

func TestSecurity_SUP03_DependenciesAtLeastFixedVersions(t *testing.T) {
	securitytest.Open(t, "SUP-03")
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

func TestSecurity_SUP07_CloudBuildDeployKeepsEnvAndUsesDedicatedSA(t *testing.T) {
	securitytest.Open(t, "SUP-07")
	cb := supRead(t, "cloudbuild.yaml")
	if strings.Contains(cb, "--set-env-vars") {
		t.Errorf("cloudbuild.yaml: --set-env-vars removes every existing env var (CONFIG_BUCKET, CADDYGEE_ALLOWED_CALLERS, ...); use --update-env-vars or a declarative service.yaml")
	}
	if !regexp.MustCompile(`(?m)^serviceAccount:`).MatchString(cb) {
		t.Errorf("cloudbuild.yaml: no serviceAccount; the build runs as the default Cloud Build account")
	}
	if regexp.MustCompile(`--cache-from=\S*:latest`).MatchString(cb) {
		t.Errorf("cloudbuild.yaml: --cache-from a mutable :latest tag lets whoever pushed it seed build layers")
	}
}

func TestSecurity_SUP08_DevTargetsDoNotShareCredentials(t *testing.T) {
	securitytest.Open(t, "SUP-08")
	if regexp.MustCompile(`\.config/gcloud:`).MatchString(supRead(t, "Makefile")) {
		t.Errorf("Makefile: mounts the whole ~/.config/gcloud (all accounts' refresh tokens) into the gateway container; mount only an ADC file")
	}
	ignore := supRead(t, "Dockerfile.test.dockerignore")
	allowlist := regexp.MustCompile(`(?m)^\*\s*$`).MatchString(ignore)
	if !allowlist && !regexp.MustCompile(`(?m)^(\*\*/)?\*\.json\s*$`).MatchString(ignore) {
		t.Errorf("Dockerfile.test.dockerignore: COPY . . includes untracked *.json (treated as credentials by .gitignore); use an allowlist")
	}
}

var (
	supCredName = regexp.MustCompile(`(?i)(^|/)(\.env(\..*)?|id_(rsa|dsa|ecdsa|ed25519)|.*\.(pem|key|p12|pfx|jks|keystore|tfstate|tfstate\.backup)|.*(credentials|service[-_]?account|sa[-_]key|adc)[^/]*\.json|\.npmrc|\.netrc|\.git-credentials)$`)
	supCredBody = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----|"type"\s*:\s*"service_account"|"private_key_id"\s*:|ghp_[A-Za-z0-9]{36}|AKIA[0-9A-Z]{16}`)
)

func TestSecurity_SUP08_NoCredentialFilesTracked(t *testing.T) {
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
	securitytest.Open(t, "SUP-09")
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
