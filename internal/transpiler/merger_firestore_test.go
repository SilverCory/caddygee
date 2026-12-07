package transpiler_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	"caddygee/internal/transpiler"
	_ "caddygee/modules/apigeecompat"
)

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
