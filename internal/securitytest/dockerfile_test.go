package securitytest_test

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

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

func TestFinalImageRunsAsNonRoot(t *testing.T) {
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

func TestDeployPortNotExposedOrBoundToAllInterfaces(t *testing.T) {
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
