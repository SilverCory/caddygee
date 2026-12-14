package deployclient_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/oauth2"

	"caddygee/internal/deployclient"
)

// fakeServer mimics /deploy: it stores fragments and rejects any named in reject.
type fakeServer struct {
	mu        sync.Mutex
	stored    map[string]string
	reject    map[string]int
	noList    bool
	requests  []string
	sawTokens []string
}

func (f *fakeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sawTokens = append(f.sawTokens, r.Header.Get("Authorization"))
	name := r.Header.Get("X-Service-Name")
	f.requests = append(f.requests, r.Method+" "+name)
	switch r.Method {
	case http.MethodGet:
		if f.noList {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		resp := deployclient.ListResponse{Fragments: []deployclient.Fragment{}}
		for n, c := range f.stored {
			resp.Fragments = append(resp.Fragments, deployclient.Fragment{Name: n, SHA256: deployclient.Hash([]byte(c))})
		}
		json.NewEncoder(w).Encode(resp)
	case http.MethodPost:
		if code := f.reject[name]; code != 0 {
			http.Error(w, "rejected "+name, code)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.stored[name] = string(b)
	case http.MethodDelete:
		if _, ok := f.stored[name]; !ok {
			http.Error(w, "fragment not found", http.StatusNotFound)
			return
		}
		delete(f.stored, name)
	}
}

func newClient(t *testing.T, f *fakeServer) *deployclient.Client {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	c, err := deployclient.New(srv.URL+"/deploy", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}), false)
	if err != nil {
		t.Fatal(err)
	}
	deployclient.SetHTTPClient(c, srv.Client())
	return c
}

func local(pairs ...string) []deployclient.LocalFragment {
	var out []deployclient.LocalFragment
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, deployclient.LocalFragment{Name: pairs[i], Content: []byte(pairs[i+1])})
	}
	return out
}

func TestNew_RefusesPlainHTTPUnlessInsecure(t *testing.T) {
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})
	if _, err := deployclient.New("http://gw.example.com/deploy", ts, false); err == nil {
		t.Error("http URL accepted without insecure")
	}
	if _, err := deployclient.New("http://localhost:9090/deploy", ts, true); err != nil {
		t.Errorf("http URL with insecure: %v", err)
	}
	if _, err := deployclient.New("ftp://gw.example.com/deploy", ts, true); err == nil {
		t.Error("ftp URL accepted")
	}
}

func TestClient_DoesNotFollowRedirects(t *testing.T) {
	var hits int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "http://elsewhere.example.com/deploy", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(srv.Close)
	c, _ := deployclient.New(srv.URL+"/deploy", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"}), false)
	deployclient.SetHTTPClient(c, srv.Client())
	err := c.Deploy(context.Background(), "a", []byte("x"))
	if se, ok := err.(*deployclient.StatusError); !ok || se.Code != http.StatusTemporaryRedirect {
		t.Fatalf("err = %v", err)
	}
	if hits != 1 {
		t.Errorf("hits = %d", hits)
	}
}

// FuzzNewURL checks that without --insecure a client is only ever built for
// an https URL with a host, so the bearer token can't go out in the clear.
func FuzzNewURL(f *testing.F) {
	for _, s := range []string{"https://gw.example.com/deploy", "http://gw.example.com/deploy", "HTTPS://gw.example.com", "https:///deploy", "https:gw.example.com", "//gw.example.com", "https://user:pw@gw.example.com/deploy", "ftp://x", " https://x"} {
		f.Add(s)
	}
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"})
	f.Fuzz(func(t *testing.T, raw string) {
		if _, err := deployclient.New(raw, ts, false); err != nil {
			return
		}
		req, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatalf("New accepted %q, which net/http can't request: %v", raw, err)
		}
		if req.URL.Scheme != "https" || req.URL.Host == "" {
			t.Fatalf("New accepted %q without --insecure; the token would go to scheme %q host %q", raw, req.URL.Scheme, req.URL.Host)
		}
	})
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
