package apigeecompat

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func adaptCaddyfile(t *testing.T, src string) (map[string]any, error) {
	t.Helper()
	adapter := caddyfile.Adapter{ServerType: httpcaddyfile.ServerType{}}
	out, _, err := adapter.Adapt([]byte(src), nil)
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("adapter output is not JSON: %v\n%s", err, out)
	}
	return cfg, nil
}

func firestoreAppConfig(t *testing.T, cfg map[string]any) map[string]any {
	t.Helper()
	apps, _ := cfg["apps"].(map[string]any)
	fs, ok := apps["firestore"].(map[string]any)
	if !ok {
		t.Fatalf("apps.firestore missing from adapted config: %v", cfg["apps"])
	}
	return fs
}

func TestFirestoreAppGlobalOption(t *testing.T) {
	cfg, err := adaptCaddyfile(t, `{
	firestore_app {
		project_id my-project
		database_id my-db
	}
}

:8080 {
	respond 200
}
`)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	fs := firestoreAppConfig(t, cfg)
	if fs["project_id"] != "my-project" {
		t.Errorf("project_id = %v, want my-project", fs["project_id"])
	}
	if fs["database_id"] != "my-db" {
		t.Errorf("database_id = %v, want my-db", fs["database_id"])
	}
}

func TestFirestoreAppGlobalOption_DatabaseIDOptional(t *testing.T) {
	cfg, err := adaptCaddyfile(t, `{
	firestore_app {
		project_id my-project
	}
}

:8080 {
	respond 200
}
`)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	fs := firestoreAppConfig(t, cfg)
	if _, set := fs["database_id"]; set {
		t.Errorf("database_id should be omitted when not configured, got %v", fs["database_id"])
	}
}

func TestFirestoreAppGlobalOption_Errors(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string
	}{
		{"missing project_id", "database_id my-db", "project_id is required"},
		{"empty block", "", "project_id is required"},
		{"project_id without value", "project_id", "wrong argument count"},
		{"unknown subdirective", "project_id p\n\t\tregion us-east4", `unrecognised subdirective "region"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := adaptCaddyfile(t, "{\n\tfirestore_app {\n\t\t"+tt.body+"\n\t}\n}\n\n:8080 {\n\trespond 200\n}\n")
			if err == nil {
				t.Fatalf("expected error containing %q, got none", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %q, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}
