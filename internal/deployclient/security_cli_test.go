package deployclient_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/oauth2"

	"caddygee/internal/deployclient"
	"caddygee/internal/securitytest"
)

func TestSecurity_CLI06_ReadDirDoesNotFollowSymlinkOutsideDir(t *testing.T) {
	securitytest.Open(t, "CLI-06")
	root := t.TempDir()
	outside := filepath.Join(root, "secret.json")
	if err := os.WriteFile(outside, []byte(`{"private_key":"CLI06_SECRET"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "fragments")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "orders.caddyfile"), []byte("respond 200\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "leak.caddyfile")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	frags, err := deployclient.ReadDir(dir)
	if err != nil {
		return // refusing the directory is an acceptable fix
	}
	for _, f := range frags {
		if strings.Contains(string(f.Content), "CLI06_SECRET") {
			t.Errorf("ReadDir followed symlink %s.caddyfile to a file outside --dir and would deploy its contents", f.Name)
		}
	}
}

type cliListServer struct {
	mu   sync.Mutex
	body []byte
}

func (s *cliListServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "unexpected", http.StatusTeapot)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = w.Write(s.body)
}

// FuzzMakePlan checks the plan never removes a fragment that is in --dir,
// never deploys anything not in --dir, never removes without --prune, and
// with --changed-only only skips a fragment whose stored hash equals its own.
func FuzzMakePlan(f *testing.F) {
	f.Add("orders,payments", "orders,=payments,old", true, true)
	f.Add("orders", "", false, true)
	f.Add("", "orders", false, true)
	f.Add("a,a", "=a,a", true, false)
	f.Add("orders", "ORDERS, orders,orders ", true, true)
	srv := &cliListServer{}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c, err := deployclient.New(ts.URL+"/deploy", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "t"}), true)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, localSpec, storedSpec string, changedOnly, prune bool) {
		var local []deployclient.LocalFragment
		localSet := map[string][]byte{}
		for _, n := range strings.Split(localSpec, ",") {
			if n == "" {
				continue
			}
			local = append(local, deployclient.LocalFragment{Name: n, Content: []byte("content " + n)})
			localSet[n] = []byte("content " + n)
		}
		var stored []deployclient.Fragment
		storedHash := map[string]string{}
		for _, n := range strings.Split(storedSpec, ",") {
			if n == "" {
				continue
			}
			h := deployclient.Hash([]byte("other"))
			if strings.HasPrefix(n, "=") {
				n = n[1:]
				h = deployclient.Hash([]byte("content " + n))
			}
			stored = append(stored, deployclient.Fragment{Name: n, SHA256: h})
			storedHash[n] = h
		}
		b, _ := json.Marshal(deployclient.ListResponse{Fragments: stored})
		srv.mu.Lock()
		srv.body = b
		srv.mu.Unlock()

		p, err := deployclient.MakePlan(context.Background(), c, local, deployclient.Options{ChangedOnly: changedOnly, Prune: prune})
		if err != nil {
			if prune && len(local) == 0 {
				return
			}
			t.Fatalf("MakePlan: %v", err)
		}
		if prune && len(local) == 0 {
			t.Fatal("--prune with an empty --dir produced a plan")
		}
		deployed := map[string]bool{}
		for _, d := range p.Deploy {
			if _, ok := localSet[d.Name]; !ok {
				t.Fatalf("plan deploys %q, which isn't in --dir", d.Name)
			}
			deployed[d.Name] = true
		}
		for _, r := range p.Remove {
			if !prune {
				t.Fatalf("plan removes %q without --prune", r)
			}
			if _, ok := localSet[r]; ok {
				t.Fatalf("plan removes %q, which is in --dir", r)
			}
		}
		for n, content := range localSet {
			if !deployed[n] && (!changedOnly || storedHash[n] != deployclient.Hash(content)) {
				t.Fatalf("plan skips %q although the stored copy differs", n)
			}
		}
	})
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
