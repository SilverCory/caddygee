package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

const (
	adminA   = "a@project-a.iam.gserviceaccount.com"
	adminB   = "b@project-b.iam.gserviceaccount.com"
	operator = "ops@example.com"
)

func adminTestServer(t *testing.T) *deployServer {
	s := srvAdminServer(t)
	s.adminCallers = parseAllowedCallers(operator)
	return s
}

func TestAdminAuth_FailsClosedWithNoAllowlists(t *testing.T) {
	useTestGoogleKeys(t)
	s := &deployServer{audience: "https://gateway.example.com"}
	for _, email := range []string{adminA, operator} {
		req := bearerRequest(http.MethodGet, "/apps/x", mintIDToken(t, map[string]any{"email": email}), nil)
		if _, err := s.verifyAdminCaller(req); err == nil {
			t.Errorf("%s was allowed with no allowlist configured", email)
		}
	}
}

func TestAdminAuth_OperatorMustNameProject(t *testing.T) {
	s := adminTestServer(t)
	name := fmt.Sprintf("ops-product-%d", time.Now().UnixNano())
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", operator, map[string]any{"name": name, "base_paths": []string{"/orders"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("operator created a product with no project: %d %s", rec.Code, rec.Body)
	}
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", operator, map[string]any{"name": name, "project": "project-a", "base_paths": []string{"/orders"}}); rec.Code != http.StatusCreated {
		t.Errorf("operator naming a project: %d %s", rec.Code, rec.Body)
	}
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", adminB, map[string]any{"name": name + "-b", "project": "project-a", "base_paths": []string{"/orders"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("project-b's service account created a product for project-a: %d %s", rec.Code, rec.Body)
	}
}

func TestAdminAuth_RecordsOfAnotherProjectAreHidden(t *testing.T) {
	s := adminTestServer(t)
	product := fmt.Sprintf("hidden-%d", time.Now().UnixNano())
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", adminA, map[string]any{"name": product, "base_paths": []string{"/orders"}}); rec.Code != http.StatusCreated {
		t.Fatalf("create product: %d %s", rec.Code, rec.Body)
	}
	rec := srvAdminCall(t, s, s.handleApps, http.MethodPost, "/apps", adminA, map[string]any{"name": "app", "developer_id": "dev", "product_ids": []string{product}})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create app: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		AppID string `json:"app_id"`
	}
	decodeJSON(t, rec.Body.Bytes(), &created)

	for _, c := range []struct {
		h            http.HandlerFunc
		method, path string
	}{
		{s.handleProduct, http.MethodGet, "/products/" + product},
		{s.handleProduct, http.MethodDelete, "/products/" + product},
		{s.handleApp, http.MethodGet, "/apps/" + created.AppID},
		{s.handleApp, http.MethodPost, "/apps/" + created.AppID + "/revoke"},
	} {
		if rec := srvAdminCall(t, s, c.h, c.method, c.path, adminB, nil); rec.Code != http.StatusNotFound {
			t.Errorf("project-b %s %s: %d %s; want 404", c.method, c.path, rec.Code, rec.Body)
		}
	}
	if rec := srvAdminCall(t, s, s.handleApp, http.MethodGet, "/apps/"+created.AppID, adminA, nil); rec.Code != http.StatusOK {
		t.Errorf("control: project-a reading its own app: %d %s", rec.Code, rec.Body)
	}
	if rec := srvAdminCall(t, s, s.handleApp, http.MethodGet, "/apps/"+created.AppID, operator, nil); rec.Code != http.StatusOK {
		t.Errorf("control: operator reading project-a's app: %d %s", rec.Code, rec.Body)
	}
}

func TestAdminAuth_DeveloperCannotBeOverwrittenByAnotherProject(t *testing.T) {
	s := adminTestServer(t)
	email := fmt.Sprintf("dev-%d@example.com", time.Now().UnixNano())
	if rec := srvAdminCall(t, s, s.handleDevelopers, http.MethodPost, "/developers", adminA, map[string]any{"email": email}); rec.Code != http.StatusCreated {
		t.Fatalf("create developer: %d %s", rec.Code, rec.Body)
	}
	if rec := srvAdminCall(t, s, s.handleDevelopers, http.MethodPost, "/developers", adminB, map[string]any{"email": email}); rec.Code != http.StatusConflict {
		t.Errorf("project-b overwrote project-a's developer: %d %s; want 409", rec.Code, rec.Body)
	}
}

func decodeJSON(t *testing.T, b []byte, v any) {
	t.Helper()
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatalf("decoding %s: %v", b, err)
	}
}

func TestSecurity_SRV05_AppCannotBeCreatedForAnotherProjectsProduct(t *testing.T) {
	s := srvAdminServer(t)
	product := fmt.Sprintf("srv05-orders-%d", time.Now().UnixNano())
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", "a@project-a.iam.gserviceaccount.com",
		map[string]any{"name": product, "base_paths": []string{"/orders"}}); rec.Code != http.StatusCreated {
		t.Fatalf("project-a creating its product: %d %s", rec.Code, rec.Body)
	}
	if rec := srvAdminCall(t, s, s.handleDevelopers, http.MethodPost, "/developers", "b@project-b.iam.gserviceaccount.com",
		map[string]any{"email": "dev@example.com"}); rec.Code != http.StatusCreated {
		t.Fatalf("creating developer: %d %s", rec.Code, rec.Body)
	}
	rec := srvAdminCall(t, s, s.handleApps, http.MethodPost, "/apps", "b@project-b.iam.gserviceaccount.com",
		map[string]any{"name": "steal", "developer_id": "dev-example-com", "product_ids": []string{product}})
	if rec.Code == http.StatusCreated {
		t.Errorf("project-b minted an API key for project-a's product %q: %s", product, rec.Body)
	}
}

func TestSecurity_SRV05_ProductCannotBeOverwrittenByAnotherProject(t *testing.T) {
	s := srvAdminServer(t)
	product := fmt.Sprintf("srv05-payments-%d", time.Now().UnixNano())
	if rec := srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", "a@project-a.iam.gserviceaccount.com",
		map[string]any{"name": product, "base_paths": []string{"/payments"}}); rec.Code != http.StatusCreated {
		t.Fatalf("project-a creating its product: %d %s", rec.Code, rec.Body)
	}
	srvAdminCall(t, s, s.handleProducts, http.MethodPost, "/products", "b@project-b.iam.gserviceaccount.com",
		map[string]any{"name": product, "base_paths": []string{"/"}})
	srvAdminCall(t, s, s.handleProduct, http.MethodPut, "/products/"+product, "b@project-b.iam.gserviceaccount.com",
		map[string]any{"base_paths": []string{"/"}})

	snap, err := s.fsClient.Collection("api_products").Doc(product).Get(context.Background())
	if err != nil {
		t.Fatalf("reading product: %v", err)
	}
	var doc productDoc
	_ = snap.DataTo(&doc)
	if len(doc.BasePaths) != 1 || doc.BasePaths[0] != "/payments" || doc.CreatedBy != "a@project-a.iam.gserviceaccount.com" {
		t.Errorf("project-b changed project-a's product: base_paths=%v created_by=%s", doc.BasePaths, doc.CreatedBy)
	}
}
