package main

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
)

func TestMigrate(t *testing.T) {
	if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
		t.Skip("FIRESTORE_EMULATOR_HOST not set")
	}
	project := fmt.Sprintf("migrate-%d", time.Now().UnixNano())
	t.Setenv("FIRESTORE_PROJECT_ID", project)
	ctx := context.Background()
	fs, err := firestore.NewClient(ctx, project)
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	for path, data := range map[string]map[string]any{
		"api_products/orders":   {"name": "orders"},
		"api_products/payments": {"name": "payments"},
		"apps/orders-app":       {"name": "orders-app", "product_ids": []string{"orders"}},
		"apps/mixed-app":        {"name": "mixed-app", "product_ids": []string{"orders", "payments"}},
		"kvm/config":            {"backendUrl": "https://orders.example.com"},
	} {
		if _, err := fs.Doc(path).Set(ctx, data); err != nil {
			t.Fatal(err)
		}
	}
	mapping := filepath.Join(t.TempDir(), "mapping")
	os.WriteFile(mapping, []byte("# owners\nproduct orders proj-orders\nproduct payments proj-pay\nkvm config proj-orders\n"), 0o600)

	var out bytes.Buffer
	if code := runMigrate(ctx, []string{"--mapping", mapping}, &out); code != 1 {
		t.Errorf("dry run = %d, want 1 (the mixed app can't be assigned)\n%s", code, out.String())
	}
	if snap, _ := fs.Doc("api_products/orders").Get(ctx); snap.Data()["project"] != nil {
		t.Error("the dry run changed a product")
	}

	out.Reset()
	runMigrate(ctx, []string{"--mapping", mapping, "--apply"}, &out)
	for path, want := range map[string]string{
		"api_products/orders":   "proj-orders",
		"api_products/payments": "proj-pay",
		"apps/orders-app":       "proj-orders",
	} {
		snap, err := fs.Doc(path).Get(ctx)
		if err != nil || snap.Data()["project"] != want {
			t.Errorf("%s project = %v, want %s", path, snap.Data()["project"], want)
		}
	}
	if snap, _ := fs.Doc("apps/mixed-app").Get(ctx); snap.Data()["project"] != nil {
		t.Error("an app whose products belong to two projects was assigned one")
	}
	if snap, err := fs.Doc("kvm/proj-orders__config").Get(ctx); err != nil || snap.Data()["backendUrl"] != "https://orders.example.com" {
		t.Errorf("kvm map not copied to proj-orders__config: %v", err)
	}
	if !strings.Contains(out.String(), "NEEDS PROJECT  app mixed-app") {
		t.Errorf("output doesn't report the mixed app:\n%s", out.String())
	}
}
