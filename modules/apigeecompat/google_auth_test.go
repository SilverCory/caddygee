package apigeecompat_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"caddygee/internal/idtokenbind"
	"caddygee/modules/apigeecompat"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"golang.org/x/oauth2"
)

// countingFactory returns a token source constructor that counts its calls and
// fails while failing is set.
func countingFactory(calls *atomic.Int32, failing *atomic.Bool) func(context.Context, string) (oauth2.TokenSource, error) {
	return func(_ context.Context, audience string) (oauth2.TokenSource, error) {
		calls.Add(1)
		if failing.Load() {
			return nil, errors.New("no credentials")
		}
		return staticTokenSource("tok-for-" + audience), nil
	}
}

// serveGoogleAuth runs g and returns the Authorization header the transport
// would send to the audience's host. Handlers after g must not see a token.
func serveGoogleAuth(t *testing.T, g *apigeecompat.GoogleAuth) (string, error) {
	t.Helper()
	var got string
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		if h := r.Header.Get("Authorization"); h != "" {
			t.Errorf("handlers after google_auth see Authorization %q", h)
		}
		b, ok := idtokenbind.FromContext(r.Context())
		if !ok {
			t.Fatal("google_auth bound no audience to the request")
		}
		out := httptest.NewRequest(http.MethodGet, "https://backend.example/", nil)
		if err := b.Attach(out, idtokenbind.Conn{TLSVerified: true}); err != nil {
			return err
		}
		got = out.Header.Get("Authorization")
		return nil
	})
	err := g.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), next)
	return got, err
}

func TestGoogleAuth_ProvisionDoesNotCreateTokenSource(t *testing.T) {
	var calls atomic.Int32
	var failing atomic.Bool
	failing.Store(true)
	defer apigeecompat.SetNewIDTokenSource(countingFactory(&calls, &failing))()

	g := &apigeecompat.GoogleAuth{Audience: "https://backend.example"}
	if err := g.Provision(apigeecompat.ZeroContext()); err != nil {
		t.Fatalf("Provision without credentials: %v", err)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("Provision created %d token sources, want 0", n)
	}
}

func TestGoogleAuth_CreatesTokenSourceOnFirstRequestAndRetriesFailures(t *testing.T) {
	var calls atomic.Int32
	var failing atomic.Bool
	failing.Store(true)
	defer apigeecompat.SetNewIDTokenSource(countingFactory(&calls, &failing))()

	g := &apigeecompat.GoogleAuth{Audience: "https://backend.example"}
	if err := g.Provision(apigeecompat.ZeroContext()); err != nil {
		t.Fatal(err)
	}

	if _, err := serveGoogleAuth(t, g); err == nil {
		t.Fatal("expected an error while credentials are unavailable")
	}

	failing.Store(false)
	for i := 0; i < 2; i++ {
		got, err := serveGoogleAuth(t, g)
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		if got != "Bearer tok-for-https://backend.example" {
			t.Fatalf("request %d: Authorization = %q", i, got)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("token source created %d times, want 2 (one failure, then once)", n)
	}
}

func TestGoogleAuth_ConcurrentFirstRequestsCreateOneTokenSource(t *testing.T) {
	var calls atomic.Int32
	var failing atomic.Bool
	defer apigeecompat.SetNewIDTokenSource(countingFactory(&calls, &failing))()

	g := &apigeecompat.GoogleAuth{Audience: "https://backend.example"}
	if err := g.Provision(apigeecompat.ZeroContext()); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := serveGoogleAuth(t, g); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := calls.Load(); n != 1 {
		t.Fatalf("token source created %d times, want 1", n)
	}
}

func TestServiceCallout_ProvisionDoesNotCreateTokenSource(t *testing.T) {
	var calls atomic.Int32
	var failing atomic.Bool
	failing.Store(true)
	defer apigeecompat.SetNewIDTokenSource(countingFactory(&calls, &failing))()

	s := &apigeecompat.ServiceCallout{TargetURL: "https://callout.example", Audience: "https://callout.example"}
	if err := s.Provision(apigeecompat.ZeroContext()); err != nil {
		t.Fatalf("Provision without credentials: %v", err)
	}
	if n := calls.Load(); n != 0 {
		t.Fatalf("Provision created %d token sources, want 0", n)
	}
}
