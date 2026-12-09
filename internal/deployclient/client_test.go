package deployclient_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

func TestRun_DeploysEverythingByDefault(t *testing.T) {
	f := &fakeServer{stored: map[string]string{"a": "same"}}
	c := newClient(t, f)
	var out bytes.Buffer
	if err := deployclient.Run(context.Background(), c, local("a", "same", "b", "new"), deployclient.Options{}, &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.requests, ","); got != "POST a,POST b" {
		t.Errorf("requests = %s", got)
	}
	if f.sawTokens[0] != "Bearer tok" {
		t.Errorf("Authorization = %q", f.sawTokens[0])
	}
}

func TestRun_ChangedOnlyAndPrune(t *testing.T) {
	f := &fakeServer{stored: map[string]string{"same": "x", "changed": "old", "gone": "y"}}
	c := newClient(t, f)
	var out bytes.Buffer
	opts := deployclient.Options{ChangedOnly: true, Prune: true}
	if err := deployclient.Run(context.Background(), c, local("changed", "new", "new", "z", "same", "x"), opts, &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.requests, ","); got != "GET ,POST changed,POST new,DELETE gone" {
		t.Errorf("requests = %s", got)
	}
	if !strings.Contains(out.String(), "2 deployed, 1 removed, 1 unchanged, 0 failed") {
		t.Errorf("summary missing:\n%s", out.String())
	}
}

func TestRun_CarriesOnAfterFailure(t *testing.T) {
	f := &fakeServer{stored: map[string]string{}, reject: map[string]int{"a": http.StatusUnprocessableEntity}}
	c := newClient(t, f)
	var out bytes.Buffer
	err := deployclient.Run(context.Background(), c, local("a", "1", "b", "2"), deployclient.Options{}, &out)
	if err == nil {
		t.Fatal("expected an error")
	}
	if _, ok := f.stored["b"]; !ok {
		t.Error("b was not deployed after a failed")
	}
	if !strings.Contains(out.String(), "FAILED deploy a: HTTP 422: rejected a") {
		t.Errorf("failure not reported:\n%s", out.String())
	}
}

func TestRun_DryRunChangesNothing(t *testing.T) {
	f := &fakeServer{stored: map[string]string{"gone": "y"}}
	c := newClient(t, f)
	var out bytes.Buffer
	opts := deployclient.Options{ChangedOnly: true, Prune: true, DryRun: true}
	if err := deployclient.Run(context.Background(), c, local("a", "1"), opts, &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.requests, ","); got != "GET " {
		t.Errorf("requests = %s", got)
	}
	if !strings.Contains(out.String(), "would deploy a") || !strings.Contains(out.String(), "would remove gone") {
		t.Errorf("dry run output:\n%s", out.String())
	}
}

func TestRun_PruneRefusesEmptyDir(t *testing.T) {
	f := &fakeServer{stored: map[string]string{"a": "1"}}
	c := newClient(t, f)
	if err := deployclient.Run(context.Background(), c, nil, deployclient.Options{Prune: true}, io.Discard); err == nil {
		t.Fatal("expected prune with no fragments to be refused")
	}
	if len(f.requests) != 0 {
		t.Errorf("requests sent: %v", f.requests)
	}
}

func TestRun_OldServerWithoutList(t *testing.T) {
	f := &fakeServer{stored: map[string]string{}, noList: true}
	c := newClient(t, f)
	err := deployclient.Run(context.Background(), c, local("a", "1"), deployclient.Options{ChangedOnly: true}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "upgrade caddygee") {
		t.Fatalf("err = %v", err)
	}
}

func TestReadDir_RejectsBadNames(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "ok-api.caddyfile"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o644)
	got, err := deployclient.ReadDir(dir)
	if err != nil || len(got) != 1 || got[0].Name != "ok-api" {
		t.Fatalf("ReadDir = %v, %v", got, err)
	}
	os.WriteFile(filepath.Join(dir, "Bad.caddyfile"), []byte("x"), 0o644)
	if _, err := deployclient.ReadDir(dir); err == nil {
		t.Error("uppercase name accepted")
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
