package apigeecompat

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func accessLogLine(t *testing.T, r *http.Request, next caddyhttp.HandlerFunc) map[string]any {
	t.Helper()
	var out bytes.Buffer
	a := &AccessLog{out: &out}
	if err := a.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	_ = a.ServeHTTP(httptest.NewRecorder(), r, next)
	var line map[string]any
	if err := json.Unmarshal(out.Bytes(), &line); err != nil {
		t.Fatalf("log line %q: %v", out.String(), err)
	}
	return line
}

func TestAccessLogOmitsCredentials(t *testing.T) {
	r := httptest.NewRequest("GET", "/orders/list?apikey=QUERYSECRET&_debug=DEBUGSECRET", nil)
	r.Header.Set("X-Api-Key", "HEADERSECRET")
	r.Header.Set("Authorization", "Bearer TOKENSECRET")
	r.Header.Set("X-Client-Secret", "CUSTOMSECRET")
	r = r.WithContext(context.WithValue(r.Context(), caddyhttp.VarsCtxKey, map[string]any{TenantVar: "proj-a"}))
	line := accessLogLine(t, r, func(w http.ResponseWriter, r *http.Request) error {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("hello"))
		return nil
	})
	raw, _ := json.Marshal(line)
	for _, secret := range []string{"QUERYSECRET", "DEBUGSECRET", "HEADERSECRET", "TOKENSECRET", "CUSTOMSECRET"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("access log contains %s: %s", secret, raw)
		}
	}
	for k, want := range map[string]any{"msg": "handled request", "path": "/orders/list", "status": float64(201), "size": float64(5), "project": "proj-a"} {
		if line[k] != want {
			t.Errorf("%s = %v, want %v", k, line[k], want)
		}
	}
}

func TestAccessLogStatusFromHandlerError(t *testing.T) {
	line := accessLogLine(t, httptest.NewRequest("GET", "/x", nil), func(http.ResponseWriter, *http.Request) error {
		return caddyhttp.Error(http.StatusBadRequest, errors.New("ambiguous path"))
	})
	if line["status"] != float64(400) {
		t.Errorf("status = %v, want 400", line["status"])
	}
}
