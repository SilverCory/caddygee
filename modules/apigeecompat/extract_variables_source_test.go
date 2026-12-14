package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func evRun(t *testing.T, ev *ExtractVariables, r *http.Request) {
	t.Helper()
	if err := ev.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })); err != nil {
		t.Fatal(err)
	}
}

func TestExtractVars_VariablePatternReadsFlowVariableNotClient(t *testing.T) {
	ev := &ExtractVariables{Prefix: "auth", VariablePatterns: []VariablePattern{{Variable: "calloutResponse.content", Pattern: "status={ok}"}}}
	if err := ev.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}

	fs := polFS()
	r := polReq("GET", "/x", fs)
	r.Header.Set("calloutResponse.content", "status=yes")
	r.Header.Set("Calloutresponse-Content", "status=yes")
	evRun(t, ev, r)
	if got := fs.GetString("auth.ok"); got != "" {
		t.Errorf("auth.ok = %q with the callout variable unset: a client header supplied it", got)
	}

	fs = polFS()
	fs.Set("calloutResponse.content", "status=no")
	r = polReq("GET", "/x", fs)
	r.Header.Set("calloutResponse.content", "status=yes")
	evRun(t, ev, r)
	if got := fs.GetString("auth.ok"); got != "no" {
		t.Errorf("auth.ok = %q, want the callout's value %q", got, "no")
	}
}

func TestExtractVars_VariablePatternRequestVariables(t *testing.T) {
	ev := &ExtractVariables{Prefix: "u", VariablePatterns: []VariablePattern{
		{Variable: "request.header.authorization", Pattern: "Bearer {tok}"},
		{Variable: "request.queryparam.page", Pattern: "{page}"},
	}}
	if err := ev.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	fs := polFS()
	r := polReq("GET", "/x?page=3", fs)
	r.Header.Set("Authorization", "Bearer abc")
	evRun(t, ev, r)
	if fs.GetString("u.tok") != "abc" || fs.GetString("u.page") != "3" {
		t.Errorf("u.tok = %q, u.page = %q; want abc, 3", fs.GetString("u.tok"), fs.GetString("u.page"))
	}
}

func TestExtractVars_VariablePatternProvisionRefusesUnreadableSources(t *testing.T) {
	for _, name := range []string{"", "response.content", "response.header.x", "message.content", "error.message", "request.content", "request.formparam.a", "proxy.url", "client.host", "system.time", "request"} {
		ev := &ExtractVariables{VariablePatterns: []VariablePattern{{Variable: name, Pattern: "{v}"}}}
		if err := ev.Provision(polCtx()); err == nil {
			t.Errorf("variable_pattern on %q provisioned: the gateway can't read it", name)
		}
	}
}

func FuzzPOLExtractVarsProtectedNames(f *testing.F) {
	f.Add("Bearer abc", "/users/42")
	f.Add("Bearer {environment.name}", "/users/environment.name")
	f.Add("Bearer a}b{c", "/users/%2Fx")
	f.Add("", "/")
	f.Fuzz(func(t *testing.T, authz, path string) {
		protected := map[string]string{
			"environment.name":         "prod",
			"verifyapikey.VK.app_id":   "app-1",
			"jwt.VJ.decoded.claim.sub": "user-1",
		}
		fs := polFS()
		for k, v := range protected {
			fs.Set(k, v)
		}
		ev := &ExtractVariables{Prefix: "auth", HeaderPatterns: map[string]string{"Authorization": "Bearer {token}"}, PathPatterns: []string{"/users/{id}"}}
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.Path = "/" + strings.TrimPrefix(path, "/")
		r.Header["Authorization"] = []string{authz}
		r = r.WithContext(context.WithValue(r.Context(), flowStateKey, fs))
		_ = ev.ServeHTTP(httptest.NewRecorder(), r, polNoop)
		fs.mu.RLock()
		defer fs.mu.RUnlock()
		for k, v := range fs.vars {
			if want, ok := protected[k]; ok {
				if v != want {
					t.Fatalf("extract_vars overwrote protected %s with %v", k, v)
				}
				continue
			}
			if k != "auth.token" && k != "auth.id" {
				t.Fatalf("extract_vars wrote undeclared variable %q", k)
			}
		}
	})
}
