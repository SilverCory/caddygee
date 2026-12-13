package deployclient_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/oauth2"

	"caddygee/internal/deployclient"
	"caddygee/internal/securitytest"
)

type cli2Server struct {
	mu      sync.Mutex
	stored  []string
	failFor map[string]bool
	removed []string
}

func (s *cli2Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	name := r.Header.Get("X-Service-Name")
	switch r.Method {
	case http.MethodGet:
		var resp deployclient.ListResponse
		for _, n := range s.stored {
			resp.Fragments = append(resp.Fragments, deployclient.Fragment{Name: n, SHA256: "x"})
		}
		_ = json.NewEncoder(w).Encode(resp)
	case http.MethodPost:
		if s.failFor[name] {
			http.Error(w, "fragment rejected", http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusOK)
	case http.MethodDelete:
		s.removed = append(s.removed, name)
		w.WriteHeader(http.StatusOK)
	}
}

// Renaming or splitting a fragment with --prune: if the new fragment fails to
// deploy, Run still removes the old one, so the route goes down.
func TestSecurity_CLI16_PruneSkippedWhenADeployFailed(t *testing.T) {
	securitytest.Open(t, "CLI-16")
	srv := &cli2Server{stored: []string{"orders"}, failFor: map[string]bool{"orders-v2": true}}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c, err := deployclient.New(ts.URL+"/deploy", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"}), true)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	_ = deployclient.Run(context.Background(), c, []deployclient.LocalFragment{{Name: "orders-v2", Content: []byte("x")}}, deployclient.Options{Prune: true}, &out)
	srv.mu.Lock()
	defer srv.mu.Unlock()
	if len(srv.removed) > 0 {
		t.Errorf("deploy of orders-v2 failed but --prune still removed %v, leaving its routes unserved:\n%s", srv.removed, out.String())
	}
}

// --insecure is documented as local testing only, but sends the bearer token
// in the clear to any host.
func TestSecurity_CLI17_InsecureOnlyForLoopback(t *testing.T) {
	securitytest.Open(t, "CLI-17")
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"})
	for _, u := range []string{"http://gateway.example.com/deploy", "http://10.0.0.5:8080/deploy", "http://localhost.example.com/deploy"} {
		if _, err := deployclient.New(u, ts, true); err == nil {
			t.Errorf("--insecure accepted %s; the ID token would cross the network in clear text", u)
		}
	}
	for _, u := range []string{"http://localhost:8080/deploy", "http://127.0.0.1:8080/deploy", "http://[::1]:8080/deploy"} {
		if _, err := deployclient.New(u, ts, true); err != nil {
			t.Errorf("--insecure refused loopback %s: %v", u, err)
		}
	}
}

// FuzzClientNeverFollowsRedirect has the server answer every request with a
// fuzzed status and Location. Whatever it says, the client sends exactly one
// request per call, to the --url it was given, so the token never reaches the
// redirect target.
func FuzzClientNeverFollowsRedirect(f *testing.F) {
	f.Add(301, "http://evil.example.com/steal")
	f.Add(302, "/deploy?again")
	f.Add(307, "https://evil.example.com/deploy")
	f.Add(308, "//evil.example.com")
	f.Add(200, "")
	f.Add(303, "http://127.0.0.1:1/")
	var other atomic.Int32
	otherSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { other.Add(1) }))
	defer otherSrv.Close()
	var hits atomic.Int32
	var mu sync.Mutex
	var code int
	var loc string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		c, l := code, loc
		mu.Unlock()
		if l != "" {
			w.Header().Set("Location", l)
		}
		w.WriteHeader(c)
	}))
	defer srv.Close()
	client, err := deployclient.New(srv.URL+"/deploy", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"}), true)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, c int, l string) {
		if c < 200 || c > 599 || strings.ContainsAny(l, "\r\n\x00") {
			return
		}
		if strings.Contains(l, "evil.example.com") {
			l = strings.Replace(l, "evil.example.com", strings.TrimPrefix(otherSrv.URL, "http://"), 1)
		}
		mu.Lock()
		code, loc = c, l
		mu.Unlock()
		hits.Store(0)
		other.Store(0)
		_ = client.Deploy(context.Background(), "orders", []byte("x"))
		if n := hits.Load(); n != 1 {
			t.Fatalf("status %d Location %q: client sent %d requests for one deploy", c, l, n)
		}
		if other.Load() != 0 {
			t.Fatalf("status %d Location %q: client followed the redirect to another host", c, l)
		}
	})
}
