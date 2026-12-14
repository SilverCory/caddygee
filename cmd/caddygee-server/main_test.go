package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"syscall"
	"testing"
)

func TestSecurity_SRV03_EmptyAllowlistAllowsNobody(t *testing.T) {
	s := &deployServer{allowedCallers: parseAllowedCallers("")}
	if s.callerAllowed("anyone@unrelated-project.iam.gserviceaccount.com") {
		t.Error("callerAllowed accepted an arbitrary service account with CADDYGEE_ALLOWED_CALLERS unset; an empty allowlist must allow nobody")
	}
}

func TestSecurity_SRV03_DeployRejectsUnlistedCallerWhenAllowlistUnset(t *testing.T) {
	useTestGoogleKeys(t)
	h := newSrvHarness(t)
	h.s.verifyToken = nil // real idtoken.Validate path
	tok := mintIDToken(t, map[string]any{"email": "intruder@unrelated-project.iam.gserviceaccount.com"})
	req := bearerRequest(http.MethodGet, "/deploy", tok, nil)
	rec := httptest.NewRecorder()
	h.s.handleDeploy(rec, req)
	if rec.Code == http.StatusOK {
		t.Errorf("GET /deploy succeeded (200) for a service account from an unrelated project with no allowlist configured; want 401/403/503")
	}
}

func TestSecurity_SRV05_DebugTokenRequiresAllowedCaller(t *testing.T) {
	useTestGoogleKeys(t)
	s := &deployServer{
		audience:        "https://gateway.example.com",
		allowedCallers:  parseAllowedCallers("deployer@my-project.iam.gserviceaccount.com"),
		debugSigningKey: []byte("k"),
	}
	for _, email := range []string{"intruder@unrelated-project.iam.gserviceaccount.com", "someone@gmail.com"} {
		rec := httptest.NewRecorder()
		s.handleDebugToken(rec, bearerRequest(http.MethodPost, "/debug-token", mintIDToken(t, map[string]any{"email": email}), nil))
		if rec.Code == http.StatusOK {
			t.Errorf("POST /debug-token issued a token to %s, who is in no allowlist", email)
		}
	}
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Ino
}

func TestCaddyfileWrittenAtomically(t *testing.T) {
	h := newSrvHarness(t)
	h.gcs.put("bucket", "my-project/orders.caddyfile", "route /orders {\n\trespond ok\n}")
	writers := map[string]func(){
		"cold start": func() {
			if err := h.s.buildAndWriteCaddyfile(context.Background()); err != nil {
				t.Fatal(err)
			}
		},
		"fallback": h.s.writeFallbackCaddyfile,
	}
	for name, write := range writers {
		if err := os.WriteFile(h.s.caddyfilePath, []byte("old"), 0o644); err != nil {
			t.Fatal(err)
		}
		before := inode(t, h.s.caddyfilePath)
		write()
		if inode(t, h.s.caddyfilePath) == before {
			t.Errorf("%s: Caddyfile rewritten in place (same inode); a reader can see it empty or partial. Write a temp file and rename it", name)
		}
	}
}

func TestCallerAllowed(t *testing.T) {
	empty := &deployServer{allowedCallers: parseAllowedCallers("")}
	if empty.callerAllowed("anyone@other-project.iam.gserviceaccount.com") {
		t.Error("empty allowlist must allow nobody")
	}

	s := &deployServer{allowedCallers: parseAllowedCallers("deployer@p.iam.gserviceaccount.com, Ops@p.iam.gserviceaccount.com")}
	for email, want := range map[string]bool{
		"deployer@p.iam.gserviceaccount.com": true,
		"ops@p.iam.gserviceaccount.com":      true,
		"intruder@x.iam.gserviceaccount.com": false,
	} {
		if got := s.callerAllowed(email); got != want {
			t.Errorf("callerAllowed(%q) = %v, want %v", email, got, want)
		}
	}
}
