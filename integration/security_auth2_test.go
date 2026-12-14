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
	"sync"
	"testing"
	"time"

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

const srv14Minted = "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjk5OTk5OTk5OTl9.minted-gateway-token"

// srv14Recorder is an upstream that records every header value it receives.
type srv14Recorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *srv14Recorder) handler(extra http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		r.mu.Lock()
		for name, vals := range req.Header {
			for _, v := range vals {
				r.seen = append(r.seen, name+": "+v)
			}
		}
		r.mu.Unlock()
		if extra != nil {
			extra(w, req)
		}
	}
}

func (r *srv14Recorder) sawToken() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, s := range r.seen {
		if strings.Contains(s, srv14Minted) {
			return s
		}
	}
	return ""
}

func (r *srv14Recorder) reset() {
	r.mu.Lock()
	r.seen = nil
	r.mu.Unlock()
}

// srv14Env is a gateway that mints srv14Minted through a fake service account,
// a plain HTTP collector on another host, and a TLS audience server on
// 127.0.0.1 whose certificate the gateway trusts (SSL_CERT_FILE).
type srv14Env struct {
	gw                  *gatewayHandle
	collector, audience *srv14Recorder
	collectorURL        string
	audienceURL         string // https://127.0.0.1:<port>
	tokenSeenInLog      <-chan string
}

func newSRV14Env(t *testing.T) *srv14Env {
	t.Helper()
	sa := auth2FakeServiceAccount(t, srv14Minted)
	e := &srv14Env{collector: &srv14Recorder{}, audience: &srv14Recorder{}}
	collector := httptest.NewServer(e.collector.handler(nil))
	t.Cleanup(collector.Close)
	e.collectorURL = collector.URL
	aud := httptest.NewTLSServer(e.audience.handler(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/redirect/x" {
			http.Redirect(w, r, collector.URL+"/stolen", http.StatusFound)
		}
	}))
	t.Cleanup(aud.Close)
	e.audienceURL = aud.URL
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: aud.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	e.gw = startGatewayWithOpts(t, "test", []string{"GOOGLE_APPLICATION_CREDENTIALS=" + sa, "SSL_CERT_FILE=" + ca})
	e.tokenSeenInLog = e.gw.caddyLog.Watch(srv14Minted)
	return e
}

// GoogleAuth to the audience's own host over verified https still sends the
// token, and only there.
func TestSecurity_SRV14_GoogleAuthStillAuthenticatesToItsAudience(t *testing.T) {
	e := newSRV14Env(t)
	e.gw.DeployFragment("ok", "route /ok/* {\n\tgoogle_auth https://127.0.0.1\n\treverse_proxy "+e.audienceURL+"\n}")
	resp := e.gw.GET("/ok/x")
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /ok/x: %d %s", resp.StatusCode, b)
	}
	if got := e.audience.sawToken(); got != "Authorization: Bearer "+srv14Minted {
		t.Errorf("the audience's own host got %q, want Authorization: Bearer <token>", got)
	}
}

// The gateway's ID token from google_auth must reach only the audience's host:
// not the client, not a placeholder, and not an upstream in a later route.
func TestSecurity_SRV14_GoogleAuthTokenNotExposedAtRuntime(t *testing.T) {
	e := newSRV14Env(t)
	collectorHost := strings.TrimPrefix(e.collectorURL, "http://")
	cases := []struct {
		name, service, fragment, path string
	}{
		{"respond body", "echo", "route /echo/* {\n\tgoogle_auth https://svc-a.example.com\n\trespond \"{http.request.header.Authorization}\"\n}", "/echo/x"},
		{"response header", "hdr", "route /hdr/* {\n\tgoogle_auth https://svc-a.example.com\n\theader X-T \"{http.request.header.Authorization}\"\n\trespond ok\n}", "/hdr/x"},
		{"request_header copy to the audience", "reqhdr", "route /reqhdr/* {\n\tgoogle_auth https://127.0.0.1\n\trequest_header X-Copy \"{http.request.header.Authorization}\"\n\treverse_proxy " + e.audienceURL + " {\n\t\theader_up X-Copy2 \"{http.request.header.Authorization}\"\n\t}\n}", "/reqhdr/x"},
		{"header_up to the collector", "hup", "route /hup/* {\n\tgoogle_auth https://svc-a.example.com\n\treverse_proxy " + collectorHost + " {\n\t\theader_up X-Copy \"{http.request.header.Authorization}\"\n\t}\n}", "/hup/x"},
		{"vars", "vars", "route /vars/* {\n\tgoogle_auth https://svc-a.example.com\n\tvars tok \"{http.request.header.Authorization}\"\n\trespond \"{http.vars.tok}\"\n}", "/vars/x"},
		// Caddy runs the more specific matcher first, so the google_auth route
		// runs and falls through to the proxy route on the same request.
		{"later route, plain http to another host", "split", "@tok path /split/x*\n@out path /split/*\nroute @tok {\n\tgoogle_auth https://svc-b.example.com\n}\nroute @out {\n\treverse_proxy " + e.collectorURL + "\n}", "/split/x"},
		{"later route, method matcher", "meth", "route /meth/* {\n\tgoogle_auth https://svc-b.example.com\n}\n@later {\n\tpath /meth/*\n\tmethod GET\n}\nroute @later {\n\treverse_proxy " + e.collectorURL + "\n}", "/meth/x"},
		{"later route to the audience host over http", "plain", "@tok path /plain/x*\n@out path /plain/*\nroute @tok {\n\tgoogle_auth https://127.0.0.1\n}\nroute @out {\n\treverse_proxy " + e.collectorURL + "\n}", "/plain/x"},
		{"http instead of https to the audience host", "http", "route /http/* {\n\tgoogle_auth http://" + collectorHost + "\n\treverse_proxy " + e.collectorURL + "\n}", "/http/x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e.collector.reset()
			e.audience.reset()
			code, body := auth2TryDeploy(t, e.gw, c.service, c.fragment)
			if code != http.StatusOK {
				t.Logf("deploy refused (%d): %s", code, body)
				return
			}
			time.Sleep(200 * time.Millisecond)
			resp := e.gw.GET(c.path)
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if strings.Contains(string(b), srv14Minted) {
				t.Error("the ID token was returned to an anonymous client in the response body")
			}
			for name, vals := range resp.Header {
				if strings.Contains(strings.Join(vals, " "), srv14Minted) {
					t.Errorf("the ID token was returned to the client in response header %s", name)
				}
			}
			if got := e.collector.sawToken(); got != "" {
				t.Errorf("another host received the ID token: %q", got)
			}
			if got := e.audience.sawToken(); got != "" && !strings.HasPrefix(got, "Authorization: ") {
				t.Errorf("the audience got the token in a header a tenant chose: %q", got)
			}
		})
	}

	t.Run("redirect from the audience host", func(t *testing.T) {
		e.collector.reset()
		e.gw.DeployFragment("redirect", "route /redirect/* {\n\tgoogle_auth https://127.0.0.1\n\treverse_proxy "+e.audienceURL+"\n}")
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.Get("http://localhost:" + e.gw.caddyPort + "/redirect/x")
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusFound {
			t.Fatalf("got %d, want the audience's 302 passed through", resp.StatusCode)
		}
		if strings.Contains(string(b), srv14Minted) || strings.Contains(resp.Header.Get("Location"), srv14Minted) {
			t.Error("the redirect response carried the ID token")
		}
		if got := e.collector.sawToken(); got != "" {
			t.Errorf("the gateway followed the redirect with the token: %q", got)
		}
	})

	select {
	case line := <-e.tokenSeenInLog:
		t.Errorf("the ID token appeared in Caddy's log: %s", line)
	default:
	}
}
