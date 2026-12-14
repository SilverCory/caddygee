package deployclient_test

import (
	"bytes"
	"caddygee/internal/deployclient"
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
)

type cliListServer struct {
	mu   sync.Mutex
	body []byte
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

func (s *cliListServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "unexpected", http.StatusTeapot)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = w.Write(s.body)
}
