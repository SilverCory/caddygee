package apigeecompat

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/go-jose/go-jose/v4"

	"caddygee/internal/dialguard"
)

func guardTarget(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("{}"))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &hits
}

func TestServiceCalloutRefusesInternalAddressAtDial(t *testing.T) {
	t.Setenv(dialguard.TestAllowLoopbackEnv, "")
	target, hits := guardTarget(t)
	for _, u := range []string{target, "http://169.254.169.254/computeMetadata/v1/"} {
		sc := &ServiceCallout{TargetURL: u, ResponseVar: "r", TimeoutSeconds: 2}
		if err := sc.Provision(ZeroContext()); err != nil {
			t.Fatalf("Provision: %v", err)
		}
		mgr := FlowStateManager{}
		next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
		err := mgr.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), wrapGuardMW(sc, next))
		if err == nil {
			t.Errorf("callout to %s succeeded", u)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the callout reached a loopback server %d times", hits.Load())
	}
}

func TestServiceCalloutTestSwitchAllowsLoopbackOnly(t *testing.T) {
	target, hits := guardTarget(t)
	sc := &ServiceCallout{TargetURL: target, ResponseVar: "r", TimeoutSeconds: 2}
	if err := sc.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	mgr := FlowStateManager{}
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if err := mgr.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), wrapGuardMW(sc, next)); err != nil {
		t.Fatalf("callout to a test upstream failed: %v", err)
	}
	if hits.Load() != 1 {
		t.Errorf("test upstream got %d requests, want 1", hits.Load())
	}
}

func TestServiceCalloutRefusesTestSwitchOnCloudRun(t *testing.T) {
	t.Setenv("K_SERVICE", "caddygee")
	sc := &ServiceCallout{TargetURL: "https://api.example.com/", ResponseVar: "r"}
	if err := sc.Provision(ZeroContext()); err == nil {
		t.Error("service_callout provisioned with the loopback test switch on Cloud Run")
	}
}

func TestVerifyJWTJWKSFetchRefusesInternalAddress(t *testing.T) {
	t.Setenv(dialguard.TestAllowLoopbackEnv, "")
	k, _, _ := authKeys(t)
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "a", Algorithm: "RS256", Use: "sig"}}})
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	v := &VerifyJWT{Algorithm: "RS256", JWKSURI: srv.URL + "/jwks", PolicyName: "P", Issuer: authIss, Audience: authAud}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if _, nextRan, _ := authServe(v, authBearer(authSign(t, jose.RS256, k, "a", authGoodClaims()))); nextRan {
		t.Error("a token was accepted with keys fetched from a loopback JWKS URL")
	}
	if hits.Load() != 0 {
		t.Errorf("the JWKS fetch reached a loopback server %d times", hits.Load())
	}
}

func wrapGuardMW(mw caddyhttp.MiddlewareHandler, next http.Handler) caddyhttp.Handler {
	return caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		return mw.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			next.ServeHTTP(w, r)
			return nil
		}))
	})
}
