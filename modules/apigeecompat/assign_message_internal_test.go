package apigeecompat

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSecurity_POL04_FlowvarValueNotExpandedAgain(t *testing.T) {
	fs := polFS()
	fs.Set("private.backend_secret", "s3cr3t")
	fs.Set("req.name", "{private.backend_secret}")

	a := AssignMessage{SetHeaders: map[string]string{"X-Name": "{flowvar.req.name}"}, Phase: "request"}
	r := polReq("GET", "/", fs)
	_ = a.ServeHTTP(httptest.NewRecorder(), r, polNoop)
	if got := r.Header.Get("X-Name"); got != "{private.backend_secret}" {
		t.Errorf("client value {private.backend_secret} was expanded to %q in a request header", got)
	}

	resp := AssignMessage{SetBody: `{"hello":"{flowvar.req.name}"}`, Phase: "response"}
	w := httptest.NewRecorder()
	_ = resp.ServeHTTP(w, polReq("GET", "/", fs), polNoop)
	if strings.Contains(w.Body.String(), "s3cr3t") {
		t.Errorf("response body leaked a flow variable to the client: %s", w.Body.String())
	}
}

func FuzzPOLAssignMessageNoPlaceholderExpansion(f *testing.F) {
	for _, s := range []string{"{secret.value}", "x{secret.value}y", "{flowvar.secret.value}", "{{secret.value}}", "plain", "{"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, client string) {
		if strings.Contains(client, "SECRETVALUE") {
			return
		}
		fs := polFS()
		fs.Set("secret.value", "SECRETVALUE")
		fs.Set("client.in", client)
		for _, tmpl := range []string{"{flowvar.client.in}", "a {client.in} b", "{client.in}{flowvar.client.in}"} {
			a := AssignMessage{SetBody: tmpl, Phase: "response"}
			w := httptest.NewRecorder()
			_ = a.ServeHTTP(w, polReq("GET", "/", fs), polNoop)
			if strings.Contains(w.Body.String(), "SECRETVALUE") {
				t.Fatalf("template %q with client value %q expanded a flow variable: %q", tmpl, client, w.Body.String())
			}
		}
	})
}

func TestSecurity_POL04_TemplatesStillExpand(t *testing.T) {
	fs := polFS()
	fs.Set("user.id", "42")
	fs.Set("user.name", "{user.id}")
	fs.Set("environment.name", "prod")

	a := AssignMessage{
		SetHeaders: map[string]string{
			"X-Both":    "{flowvar.user.id}-{environment.name}",
			"X-Literal": "{user.name}/{flowvar.user.name}",
			"X-Missing": "{flowvar.nope}{nope}",
		},
		AddHeaders: map[string]string{"X-Add": "id={user.id}"},
		Phase:      "request",
	}
	r := polReq("GET", "/", fs)
	_ = a.ServeHTTP(httptest.NewRecorder(), r, polNoop)
	for h, want := range map[string]string{
		"X-Both":    "42-prod",
		"X-Literal": "{user.id}/{user.id}",
		"X-Missing": "{flowvar.nope}{nope}",
		"X-Add":     "id=42",
	} {
		if got := r.Header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}

	resp := AssignMessage{SetHeaders: map[string]string{"X-Out": "{flowvar.user.name}"}, SetBody: "{user.name}", Phase: "response"}
	w := httptest.NewRecorder()
	_ = resp.ServeHTTP(w, polReq("GET", "/", fs), polNoop)
	if got := w.Header().Get("X-Out"); got != "{user.id}" {
		t.Errorf("response header = %q, want literal {user.id}", got)
	}
	if got := w.Body.String(); got != "{user.id}" {
		t.Errorf("response body = %q, want literal {user.id}", got)
	}
}
