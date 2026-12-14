package main

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestSecurity_CLI05_ProductAPIRejectsRootBasePaths(t *testing.T) {
	s := srvAdminServer(t)
	a := "a@project-a.iam.gserviceaccount.com"
	name := fmt.Sprintf("cli05-%d", time.Now().UnixNano())
	for _, body := range []map[string]any{
		{"name": name},
		{"name": name, "base_paths": []string{}},
		{"name": name, "base_paths": []string{"/"}},
		{"name": name, "base_paths": []string{""}},
		{"name": name, "base_paths": []string{"/orders", "/"}},
		{"name": name, "base_paths": []string{"/orders/*"}},
	} {
		if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", a, body); rec.Code != http.StatusBadRequest {
			t.Errorf("POST /products %v = %d, want 400", body, rec.Code)
		}
	}

	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", a,
		map[string]any{"name": name, "base_paths": []string{"/orders"}}); rec.Code != http.StatusCreated {
		t.Fatalf("POST /products with a real base path = %d %s", rec.Code, rec.Body)
	}
	for _, body := range []map[string]any{
		{"base_paths": []string{"/"}},
		{"base_paths": []string{}},
		{"project_wide": false, "base_paths": []string{""}},
	} {
		if rec := srvAdminCall(t, s, s.handleProduct, http.MethodPut, "/products/"+name, a, body); rec.Code != http.StatusBadRequest {
			t.Errorf("PUT /products %v = %d, want 400", body, rec.Code)
		}
	}
	if rec := srvAdminCall(t, s, s.handleProduct, http.MethodPut, "/products/"+name, a,
		map[string]any{"project_wide": true, "base_paths": []string{}}); rec.Code != http.StatusNoContent {
		t.Fatalf("PUT project_wide=true = %d %s", rec.Code, rec.Body)
	}
	snap, err := s.fsClient.Collection("api_products").Doc(name).Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var doc productDoc
	_ = snap.DataTo(&doc)
	if !doc.ProjectWide || doc.Project != "project-a" {
		t.Errorf("after PUT: project_wide=%v project=%q", doc.ProjectWide, doc.Project)
	}
	// Turning project_wide off again needs a real base path.
	if rec := srvAdminCall(t, s, s.handleProduct, http.MethodPut, "/products/"+name, a,
		map[string]any{"project_wide": false}); rec.Code != http.StatusBadRequest {
		t.Errorf("PUT project_wide=false with no base paths = %d, want 400", rec.Code)
	}

	wide := name + "-wide"
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", a,
		map[string]any{"name": wide, "project_wide": true}); rec.Code != http.StatusCreated {
		t.Errorf("POST a project_wide product = %d %s", rec.Code, rec.Body)
	}
}
