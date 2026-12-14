package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"caddygee/internal/securitytest"
)

// The developer and app status endpoints decide who can cut off a consumer's
// access, so another project must not reach them and the owner's change must
// reach the records verify_api_key reads.

func TestAdminDeveloperStatusScopedToProject(t *testing.T) {
	s := adminTestServer(t)
	email := fmt.Sprintf("status-%d@example.com", time.Now().UnixNano())
	rec := srvAdminCall(t, s, s.handleDevelopers, http.MethodPost, "/developers", adminA, map[string]any{"email": email})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create developer: %d %s", rec.Code, rec.Body)
	}
	var created struct {
		DeveloperID string `json:"developer_id"`
	}
	decodeJSON(t, rec.Body.Bytes(), &created)
	path := "/developers/" + created.DeveloperID

	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		if rec := srvAdminCall(t, s, s.handleDeveloper, method, path, adminB, nil); rec.Code != http.StatusNotFound {
			t.Errorf("project-b %s %s: %d %s; want 404", method, path, rec.Code, rec.Body)
		}
	}
	if got := adminDeveloperStatus(t, s, adminA, path); got != "active" {
		t.Fatalf("after project-b's attempts, status = %q; want active", got)
	}

	if rec := srvAdminCall(t, s, s.handleDeveloper, http.MethodDelete, path, adminA, nil); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("project-a deactivating its own developer: %d %s", rec.Code, rec.Body)
	}
	if got := adminDeveloperStatus(t, s, adminA, path); got != "inactive" {
		t.Errorf("after project-a deactivated it, status = %q; want inactive", got)
	}
	if got := adminDeveloperStatus(t, s, operator, path); got != "inactive" {
		t.Errorf("operator reading project-a's developer: status = %q; want inactive", got)
	}
}

func TestAdminAppStatusReachesTheKey(t *testing.T) {
	s := adminTestServer(t)
	product := fmt.Sprintf("status-%d", time.Now().UnixNano())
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
	appPath := "/apps/" + created.AppID

	check := func(when, wantStatus string, wantEnabled bool) {
		t.Helper()
		ctx := context.Background()
		app, err := s.fsClient.Collection("apps").Doc(created.AppID).Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := app.Data()["status"].(string); got != wantStatus {
			t.Errorf("%s: app status %q; want %q", when, got, wantStatus)
		}
		hash, _ := app.Data()["consumer_key"].(string)
		key, err := s.fsClient.Collection("api_keys").Doc(hash).Get(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := key.Data()["enabled"].(bool); got != wantEnabled {
			t.Errorf("%s: api_keys enabled = %v; want %v", when, got, wantEnabled)
		}
	}
	check("new app", "approved", true)

	if rec := srvAdminCall(t, s, s.handleApp, http.MethodPost, appPath+"/revoke", adminA, nil); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("project-a revoking its own app: %d %s", rec.Code, rec.Body)
	}
	check("after revoke", "revoked", false)

	if rec := srvAdminCall(t, s, s.handleApp, http.MethodPost, appPath+"/approve", adminB, nil); rec.Code != http.StatusNotFound {
		t.Errorf("project-b approving project-a's app: %d %s; want 404", rec.Code, rec.Body)
	}
	check("after project-b's approve", "revoked", false)

	if rec := srvAdminCall(t, s, s.handleApp, http.MethodPost, appPath+"/approve", adminA, nil); rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
		t.Fatalf("project-a approving its own app: %d %s", rec.Code, rec.Body)
	}
	check("after approve", "approved", true)

	if rec := srvAdminCall(t, s, s.handleApp, http.MethodPost, appPath+"/disable", adminA, nil); rec.Code < 400 {
		t.Errorf("unknown action accepted: %d %s", rec.Code, rec.Body)
	}
}

func adminDeveloperStatus(t *testing.T, s *deployServer, caller, path string) string {
	t.Helper()
	rec := srvAdminCall(t, s, s.handleDeveloper, http.MethodGet, path, caller, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s as %s: %d %s", path, caller, rec.Code, rec.Body)
	}
	var doc struct {
		Status string `json:"status"`
	}
	decodeJSON(t, rec.Body.Bytes(), &doc)
	return doc.Status
}

func TestSecurity_SRV23_DebugTokenRevokedOnlyByItsOwner(t *testing.T) {
	securitytest.Open(t, "SRV-23")
	s := adminTestServer(t)
	s.debugSigningKey = []byte("srv23-signing-key-0123456789abcdef")

	issue := httptest.NewRecorder()
	s.handleDebugToken(issue, bearerRequest(http.MethodPost, "/debug-token", mintIDToken(t, map[string]any{"email": adminA, "sub": "sub-a"}), nil))
	if issue.Code != http.StatusOK {
		t.Fatalf("project-a getting a debug token: %d %s", issue.Code, issue.Body)
	}
	token := strings.TrimSpace(issue.Body.String())
	id, _, _ := strings.Cut(token, ".")

	revoke := func(email, sub string) int {
		req := bearerRequest(http.MethodPost, "/debug-token/revoke", mintIDToken(t, map[string]any{"email": email, "sub": sub}), strings.NewReader(url.Values{"id": {id}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		s.handleRevokeDebugToken(rec, req)
		return rec.Code
	}
	code := revoke(adminB, "sub-b")
	_, err := s.fsClient.Collection("debug_blocklist").Doc(id).Get(context.Background())
	if code < 400 || err == nil {
		t.Errorf("project-b revoked project-a's debug token (status %d, blocklist entry written: %v)", code, err == nil)
	}
}
