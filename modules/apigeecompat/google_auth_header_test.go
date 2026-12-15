package apigeecompat_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"caddygee/internal/idtokenbind"
	"caddygee/modules/apigeecompat"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func TestGoogleAuth_ServerlessHeaderKeepsClientAuthorization(t *testing.T) {
	var calls atomic.Int32
	var failing atomic.Bool
	defer apigeecompat.SetNewIDTokenSource(countingFactory(&calls, &failing))()

	g := &apigeecompat.GoogleAuth{Audience: "https://backend.example", Header: "X-Serverless-Authorization"}
	if err := g.Provision(apigeecompat.ZeroContext()); err != nil {
		t.Fatal(err)
	}
	var sent http.Header
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		b, ok := idtokenbind.FromContext(r.Context())
		if !ok {
			t.Fatal("google_auth bound no audience to the request")
		}
		out := idtokenbind.CloneForSend(r)
		out.URL.Scheme, out.URL.Host = "https", "backend.example"
		if err := b.Attach(out, idtokenbind.Conn{TLSVerified: true}); err != nil {
			return err
		}
		sent = out.Header
		return nil
	})
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Authorization", "Bearer user-token")
	if err := g.ServeHTTP(httptest.NewRecorder(), req, next); err != nil {
		t.Fatal(err)
	}
	if got := sent.Get("Authorization"); got != "Bearer user-token" {
		t.Errorf("Authorization = %q, want the client's token", got)
	}
	if got := sent.Get("X-Serverless-Authorization"); got != "Bearer tok-for-https://backend.example" {
		t.Errorf("X-Serverless-Authorization = %q, want the gateway token", got)
	}
}

func TestGoogleAuth_ProvisionRefusesOtherHeaders(t *testing.T) {
	g := &apigeecompat.GoogleAuth{Audience: "https://backend.example", Header: "X-Debug"}
	if err := g.Provision(apigeecompat.ZeroContext()); err == nil {
		t.Fatal("Provision accepted header X-Debug")
	}
}

func TestGoogleAuth_CaddyfileHeader(t *testing.T) {
	cfg := trnAdaptSite(t, "\troute /orders* {\n\t\tgoogle_auth https://backend.example {\n\t\t\theader x-serverless-authorization\n\t\t}\n\t}")
	var got any
	trnFindKey(cfg, "handler", func(p map[string]any) {
		if p["handler"] == "google_auth" {
			got = p["header"]
		}
	})
	if got != "X-Serverless-Authorization" {
		t.Errorf("header = %v, want X-Serverless-Authorization", got)
	}

	for body, want := range map[string]string{
		"header X-Debug":                   "can't carry an ID token",
		"header":                           "argument",
		"headr X-Serverless-Authorization": "unknown setting",
	} {
		_, err := trnAdaptSiteErr("\troute /orders* {\n\t\tgoogle_auth https://backend.example {\n\t\t\t" + body + "\n\t\t}\n\t}")
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want %q", body, err, want)
		}
	}
}
