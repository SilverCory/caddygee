package apigeecompat

import (
	"net/http/httptest"
	"testing"
)

func TestAssignMessageResolvesRequestVariables(t *testing.T) {
	cases := []struct {
		name, tmpl, want string
		withFS           bool
	}{
		{"header", "{request.header.authorization}", "Bearer abc", true},
		{"header via flowvar prefix", "{flowvar.request.header.Authorization}", "Bearer abc", true},
		{"absent header is empty", "{request.header.x-missing}", "", true},
		{"verb and query param", "{request.verb} {request.queryparam.q}", "POST 1", true},
		{"no flow state", "{request.header.authorization}", "Bearer abc", false},
		{"unknown flow variable kept", "{unknown.var}", "{unknown.var}", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/orders?q=1", nil)
			r.Header.Set("Authorization", "Bearer abc")
			var fs *FlowState
			if c.withFS {
				fs = polFS()
			}
			if got := resolveValue(c.tmpl, r, fs); got != c.want {
				t.Errorf("resolveValue(%q) = %q, want %q", c.tmpl, got, c.want)
			}
		})
	}
}

func TestAssignMessageCopiesAuthorizationHeader(t *testing.T) {
	fs := polFS()
	a := AssignMessage{AddHeaders: map[string]string{"X-User-Token": "{request.header.authorization}"}, Phase: "request"}
	r := polReq("GET", "/", fs)
	r.Header.Set("Authorization", "Bearer abc")
	_ = a.ServeHTTP(httptest.NewRecorder(), r, polNoop)
	if got := r.Header.Get("X-User-Token"); got != "Bearer abc" {
		t.Errorf("X-User-Token = %q, want %q", got, "Bearer abc")
	}
}

func TestAssignMessageRequestHeaderValueNotExpandedAgain(t *testing.T) {
	fs := polFS()
	fs.Set("secret.value", "SECRETVALUE")
	a := AssignMessage{SetHeaders: map[string]string{"X-Echo": "{request.header.x-in}"}, Phase: "request"}
	r := polReq("GET", "/", fs)
	r.Header.Set("X-In", "{secret.value}")
	_ = a.ServeHTTP(httptest.NewRecorder(), r, polNoop)
	if got := r.Header.Get("X-Echo"); got != "{secret.value}" {
		t.Errorf("X-Echo = %q, want the client's value unexpanded", got)
	}
}
