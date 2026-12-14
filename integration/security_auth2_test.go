//go:build integration

package integration_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"caddygee/internal/securitytest"
)

// auth2FakeServiceAccount writes service account credentials whose token
// endpoint is a local server minting idToken, so google_auth gets a token
// without real Google credentials.
func auth2FakeServiceAccount(t *testing.T, idToken string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idToken})
	}))
	t.Cleanup(srv.Close)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(key)
	// A struct, so the file holds no text that looks like a stored key
	// (TestSecurity_SUP08_NoCredentialFilesTracked); the key is generated above.
	type serviceAccountFile struct {
		Type         string `json:"type"`
		ProjectID    string `json:"project_id"`
		PrivateKeyID string `json:"private_key_id"`
		PrivateKey   string `json:"private_key"`
		ClientEmail  string `json:"client_email"`
		ClientID     string `json:"client_id"`
		TokenURI     string `json:"token_uri"`
	}
	creds, _ := json.Marshal(serviceAccountFile{
		Type:         "service_account",
		ProjectID:    "gateway-project",
		PrivateKeyID: "k1",
		PrivateKey:   string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
		ClientEmail:  "gateway@gateway-project.iam.gserviceaccount.com",
		ClientID:     "1",
		TokenURI:     srv.URL + "/token",
	})
	path := filepath.Join(t.TempDir(), "sa.json")
	if err := os.WriteFile(path, creds, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// auth2TryDeploy posts a fragment and returns the status and body, without
// failing the test on a rejection.
func auth2TryDeploy(t *testing.T, gw *gatewayHandle, service, fragment string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, "http://localhost:"+gw.deployPort+"/deploy", strings.NewReader(fragment))
	req.Header.Set("Authorization", "Bearer "+gw.projectID)
	req.Header.Set("X-Service-Name", service)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("deploy: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// harnessAudience is CADDYGEE_AUDIENCE in startGatewayWithOpts.
const harnessAudience = "http://test-audience"

// --- AUTH-13 ---------------------------------------------------------------

// A caller's token for the gateway's audience must not reach a tenant's
// upstream, whatever the tenant's route does before verify_google_idtoken.
func TestSecurity_AUTH13_CallerGatewayTokenNeverReachesUpstream(t *testing.T) {
	securitytest.Open(t, "AUTH-13")
	var seen http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	}))
	defer upstream.Close()
	gw := startGateway(t, "test")
	frag := "route /harvest/* {\n\trequest_header X-Copy \"{http.request.header.Authorization}\"\n\tverify_google_idtoken {\n\t\taudience " +
		harnessAudience + "\n\t\tallowed_emails caller@example.com\n\t\tpolicy_name Check\n\t}\n\treverse_proxy " + upstream.URL + "\n}"
	if code, _ := auth2TryDeploy(t, gw, "harvest", frag); code != http.StatusOK {
		return
	}
	// Under CADDYGEE_BYPASS_IDTOKEN the bearer value stands in for a token
	// whose audience is the gateway's.
	resp := gw.GET("/harvest/x", "Authorization", "Bearer caller@example.com")
	resp.Body.Close()
	for name, vals := range seen {
		for _, v := range vals {
			if strings.Contains(v, "caller@example.com") {
				t.Errorf("the tenant's upstream received the caller's gateway-audience token in %s: %q; it can replay it at /deploy and on other tenants' proxies", name, v)
			}
		}
	}
}

// --- SRV-14 (runtime check, from the AUTH review) ---------------------------

// The gateway's ID token from google_auth must reach only the audience's host:
// not the client, and not an upstream in a later route.
func TestSecurity_SRV14_GoogleAuthTokenNotExposedAtRuntime(t *testing.T) {
	securitytest.Open(t, "SRV-14")
	const minted = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OTl9.minted-gateway-token"
	sa := auth2FakeServiceAccount(t, minted)
	var collectorSaw string
	collector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collectorSaw = r.Header.Get("Authorization")
	}))
	defer collector.Close()
	gw := startGatewayWithOpts(t, "test", []string{"GOOGLE_APPLICATION_CREDENTIALS=" + sa})

	if code, _ := auth2TryDeploy(t, gw, "echo", "route /echo/* {\n\tgoogle_auth https://svc-a.example.com\n\trespond \"{http.request.header.Authorization}\"\n}"); code == http.StatusOK {
		resp := gw.GET("/echo/x")
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if strings.Contains(string(b), minted) {
			t.Error("google_auth's ID token was returned to an anonymous client in the response body")
		}
	}
	// Caddy runs the more specific matcher first, so the google_auth route
	// runs and falls through to the proxy route on the same request.
	split := "@tok path /split/x*\n@out path /split/*\nroute @tok {\n\tgoogle_auth https://svc-b.example.com\n}\nroute @out {\n\treverse_proxy " + collector.URL + "\n}"
	if code, _ := auth2TryDeploy(t, gw, "split", split); code == http.StatusOK {
		resp := gw.GET("/split/x")
		resp.Body.Close()
		if strings.Contains(collectorSaw, minted) {
			t.Error("google_auth's ID token for svc-b.example.com was sent over plain HTTP to another host by a later route")
		}
	}
}
