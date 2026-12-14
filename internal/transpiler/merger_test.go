package transpiler_test

import (
	"caddygee/internal/transpiler"
	_ "caddygee/modules/apigeecompat"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestSecurity_SYS06_MergedConfigRejectsAmbiguousPathsFirst(t *testing.T) {
	cfg := mergeAndAdapt(t, transpiler.Options{CloudRun: true})
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	if len(servers) == 0 {
		t.Fatalf("no servers in adapted config: %v", cfg)
	}
	for name, s := range servers {
		routes, _ := s.(map[string]any)["routes"].([]any)
		if len(routes) == 0 {
			t.Fatalf("server %s has no routes", name)
		}
		first, _ := routes[0].(map[string]any)
		if _, matched := first["match"]; matched {
			t.Errorf("server %s: first route has a matcher; the path guard must run on every request", name)
		}
		handlers, _ := first["handle"].([]any)
		// Only the access log may run before the guard, so rejected requests
		// are logged.
		if len(handlers) > 0 && handlers[0].(map[string]any)["handler"] == "access_log" {
			handlers = handlers[1:]
		}
		if len(handlers) == 0 || handlers[0].(map[string]any)["handler"] != "reject_ambiguous_path" {
			t.Errorf("server %s: first handler is %v, want reject_ambiguous_path ahead of every route", name, first["handle"])
		}
	}
}

func TestMergeForwardsDeployToDeployAddress(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.caddyfile"), []byte("route /a {\n\trespond a\n}"), 0o644); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{"": "reverse_proxy 127.0.0.1:9090", "127.0.0.1:9191": "reverse_proxy 127.0.0.1:9191"} {
		out, err := transpiler.MergeFragments(dir, transpiler.Options{CloudRun: true, DeployAddress: addr})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "handle /deploy {\n\t\t"+want+"\n\t}") {
			t.Errorf("DeployAddress %q: /deploy isn't forwarded with %q:\n%s", addr, want, out)
		}
	}
}

const verifyAPIKeyFragment = `
	@api path /api/*
	route @api {
		flow_state
		verify_api_key {
			api_key_ref request.header.x-api-key
		}
		respond 200
	}
`

// mergeAndAdapt runs the same merge caddygee-server does, then adapts the result
// with the real Caddyfile adapter and apigeecompat modules registered.
func mergeAndAdapt(t *testing.T, opts transpiler.Options) map[string]any {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "proj__svc.caddyfile"), []byte(verifyAPIKeyFragment), 0o600); err != nil {
		t.Fatal(err)
	}
	merged, err := transpiler.MergeFragments(dir, opts)
	if err != nil {
		t.Fatalf("MergeFragments: %v", err)
	}
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	out, _, err := adapter.Adapt([]byte(merged), nil)
	if err != nil {
		t.Fatalf("adapting merged Caddyfile: %v\n%s", err, merged)
	}
	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestMergeFragments_FirestoreProjectID_ReachesCaddyConfig(t *testing.T) {
	cfg := mergeAndAdapt(t, transpiler.Options{CloudRun: true, FirestoreProjectID: "my-project-123"})
	apps, _ := cfg["apps"].(map[string]any)
	fs, ok := apps["firestore"].(map[string]any)
	if !ok {
		t.Fatalf("apps.firestore missing: %v", cfg["apps"])
	}
	if fs["project_id"] != "my-project-123" {
		t.Fatalf("project_id = %v, want my-project-123", fs["project_id"])
	}
}

func TestMergeFragments_NoFirestoreProjectID_NoFirestoreApp(t *testing.T) {
	cfg := mergeAndAdapt(t, transpiler.Options{CloudRun: true})
	apps, _ := cfg["apps"].(map[string]any)
	if _, ok := apps["firestore"]; ok {
		t.Fatalf("apps.firestore should be absent when FirestoreProjectID is unset: %v", apps["firestore"])
	}
}
