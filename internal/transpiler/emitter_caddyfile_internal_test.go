package transpiler

import (
	"strings"
	"testing"
)

func TestCloudRunGlobalBlock_FirestoreProject(t *testing.T) {
	got := cloudRunGlobalBlock(Options{FirestoreProjectID: "preview-nandos-us-cu-257accf3"})
	if !strings.Contains(got, "firestore_app {\n\t\tproject_id preview-nandos-us-cu-257accf3\n\t}") {
		t.Fatalf("expected firestore_app block, got:\n%s", got)
	}
	if !strings.HasSuffix(strings.TrimSpace(got), "}") {
		t.Fatalf("global block not closed:\n%s", got)
	}
}

func TestCloudRunGlobalBlock_NoFirestoreWhenUnset(t *testing.T) {
	got := cloudRunGlobalBlock(Options{FirestoreProjectID: ""})
	if strings.Contains(got, "firestore_app") {
		t.Fatalf("firestore_app should be absent, got:\n%s", got)
	}
}

func TestCloudRunGlobalBlock_RejectsInjection(t *testing.T) {
	got := cloudRunGlobalBlock(Options{FirestoreProjectID: "x {\n}\nadmin evil:1"})
	if strings.Contains(got, "firestore_app") || strings.Contains(got, "evil") {
		t.Fatalf("invalid project ID must not reach the Caddyfile:\n%s", got)
	}
}

func TestCloudRunGlobalBlock_FirestoreDatabaseID(t *testing.T) {
	got := cloudRunGlobalBlock(Options{FirestoreProjectID: "my-project", FirestoreDatabaseID: "apikeys-db"})
	if !strings.Contains(got, "\t\tproject_id my-project\n\t\tdatabase_id apikeys-db\n\t}") {
		t.Fatalf("expected database_id in firestore_app block, got:\n%s", got)
	}
	got = cloudRunGlobalBlock(Options{FirestoreProjectID: "my-project", FirestoreDatabaseID: "db\n}\nadmin evil:1"})
	if strings.Contains(got, "evil") || !strings.Contains(got, "firestore_app") {
		t.Fatalf("invalid database ID must be dropped, project kept:\n%s", got)
	}
}
