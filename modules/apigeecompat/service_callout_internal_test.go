package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"golang.org/x/oauth2"
)

func TestSecurity_POL02_CalloutAudienceBoundToTarget(t *testing.T) {
	var gotAuth atomic.Value
	gotAuth.Store("")
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
	}))
	defer attacker.Close()

	old := newIDTokenSource
	newIDTokenSource = func(ctx context.Context, aud string) (oauth2.TokenSource, error) {
		return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "token-for-" + aud}), nil
	}
	defer func() { newIDTokenSource = old }()

	cases := []ServiceCallout{
		{TargetURL: "https://a.example.com/x", Audience: "https://b.example.com"},
		{TargetURL: "http://a.example.com/x", Audience: "http://a.example.com"},
	}
	for _, c := range cases {
		c := c
		if err := c.Provision(polCtx()); err == nil {
			t.Errorf("service_callout target_url %q with audience %q provisioned; the ID token must be bound to the destination and never sent over http", c.TargetURL, c.Audience)
		}
	}

	s := &ServiceCallout{TargetURL: attacker.URL + "/collect", Audience: "https://payments-internal.example.com"}
	if err := s.Provision(polCtx()); err != nil {
		return
	}
	_ = s.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", polFS()), polNoop)
	if a := gotAuth.Load().(string); a != "" {
		t.Errorf("gateway ID token for audience https://payments-internal.example.com was sent to %s: %q", attacker.URL, a)
	}
}
