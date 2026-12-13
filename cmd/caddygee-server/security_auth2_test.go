package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"caddygee/internal/securitytest"
)

// --- AUTH-13 ---------------------------------------------------------------

func auth2IDTokenFragment(path, audience string) string {
	return "route " + path + " {\n\tverify_google_idtoken {\n\t\taudience " + audience +
		"\n\t\tallowed_emails caller@example.com\n\t\tpolicy_name Check\n\t}\n\trespond ok\n}"
}

// A caller's token for a proxy must not also be a credential for /deploy:
// the tenant controls whether its route strips the header, and can copy it
// before verify_google_idtoken runs.
func TestSecurity_AUTH13_ProxyCannotVerifyTheDeployAudience(t *testing.T) {
	securitytest.Open(t, "AUTH-13")
	h := newSrvHarness(t)
	for _, aud := range []string{h.s.audience, h.s.audience + "/", strings.ToUpper(h.s.audience)} {
		if rec := h.deploy("tenant-a", "orders", auth2IDTokenFragment("/orders/*", aud)); rec.Code == http.StatusOK {
			t.Errorf("a proxy verifying callers' tokens for /deploy's audience %q deployed: the tenant's route receives tokens that also authenticate those callers at /deploy, the admin API and other tenants' proxies", aud)
		}
	}
	copyFirst := "route /orders/* {\n\trequest_header X-Copy \"{http.request.header.Authorization}\"\n\tverify_google_idtoken {\n\t\taudience " +
		h.s.audience + "\n\t\tallowed_emails caller@example.com\n\t\tpolicy_name Check\n\t}\n\treverse_proxy https://orders.example.com\n}"
	if rec := h.deploy("tenant-a", "orders", copyFirst); rec.Code == http.StatusOK {
		t.Error("a route copying Authorization to another header before verify_google_idtoken removes it deployed, with /deploy's audience: the upstream receives the caller's gateway token")
	}
}

func TestSecurity_AUTH13_IDTokenAudienceOwnedByOneProject(t *testing.T) {
	securitytest.Open(t, "AUTH-13")
	h := newSrvHarness(t)
	if rec := h.deploy("tenant-a", "orders", auth2IDTokenFragment("/orders/*", "https://orders-api.example.com")); rec.Code != http.StatusOK {
		t.Fatalf("control: tenant-a's own audience: %d %s", rec.Code, rec.Body)
	}
	if rec := h.deploy("tenant-b", "payments", auth2IDTokenFragment("/payments/*", "https://orders-api.example.com")); rec.Code == http.StatusOK {
		t.Error("tenant-b deployed verify_google_idtoken for tenant-a's audience: a token a caller sends to tenant-b's proxy is accepted by tenant-a's, so tenant-b can replay it there as the caller")
	}
}

// --- AUTH-17 ---------------------------------------------------------------

func TestSecurity_AUTH17_DeveloperIDNotTakenByAnotherProject(t *testing.T) {
	securitytest.Open(t, "AUTH-17")
	s := srvAdminServer(t)
	email := fmt.Sprintf("partner-%d@example.com", time.Now().UnixNano())
	if rec := srvAdminCall(t, s, s.handleDevelopers, http.MethodPost, "/developers", "b@project-b.iam.gserviceaccount.com",
		map[string]any{"email": email}); rec.Code != http.StatusCreated {
		t.Fatalf("project-b registering the developer: %d %s", rec.Code, rec.Body)
	}
	rec := srvAdminCall(t, s, s.handleDevelopers, http.MethodPost, "/developers", "a@project-a.iam.gserviceaccount.com",
		map[string]any{"email": email})
	if rec.Code != http.StatusCreated {
		t.Fatalf("project-a can't register its own developer %s once project-b has (%d %s): project-a's apps for it skip the developer status check, and project-a can never deactivate it", email, rec.Code, strings.TrimSpace(rec.Body.String()))
	}
	var created struct {
		DeveloperID string `json:"developer_id"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if rec := srvAdminCall(t, s, s.handleDeveloper, http.MethodDelete, "/developers/"+created.DeveloperID, "a@project-a.iam.gserviceaccount.com", nil); rec.Code >= 300 {
		t.Errorf("project-a deactivating its developer: %d %s", rec.Code, rec.Body)
	}
	snap, err := s.fsClient.Collection("developers").Doc(created.DeveloperID).Get(context.Background())
	if err != nil {
		t.Fatalf("reading developer: %v", err)
	}
	if p, _ := snap.Data()["project"].(string); p != "project-a" || snap.Data()["status"] != "inactive" {
		t.Errorf("developer %s after project-a deactivated it: project=%q status=%v", created.DeveloperID, p, snap.Data()["status"])
	}
}
