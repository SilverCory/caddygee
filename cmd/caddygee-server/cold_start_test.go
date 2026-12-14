package main

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/storage"
)

// staleFragment passed the policy before AUTH-02 made base_path required, and
// no longer provisions.
const staleFragment = "route /legacy/* {\n\tverify_api_key {\n\t\tapi_key_ref request.header.x-api-key\n\t}\n\trespond ok\n}"

// slowAdaptCaddy wraps caddy so every policy adapt (the plain caddyfile
// adapter) takes delay, and counts adapts of the empty site block in dir/base.
func slowAdaptCaddy(t *testing.T, delay string) (bin, dir string) {
	dir = t.TempDir()
	bin = srv2WrapCaddy(t, `in=$(cat)
case "$*" in *"--adapter caddyfile"*)
  case "$in" in ":8080 {"*"}") [ "$(printf '%s' "$in" | wc -l)" -le 1 ] && echo x >> `+dir+`/base;; esac
  sleep `+delay+`;;
esac
printf '%s\n' "$in" | exec "$REAL" "$@"
`)
	return bin, dir
}

func TestColdStartChecksManyFragmentsConcurrently(t *testing.T) {
	const n = 40
	h := newSrvHarness(t)
	bin, dir := slowAdaptCaddy(t, "0.2")
	h.s.caddyBin = bin
	for i := 0; i < n; i++ {
		h.gcs.put("bucket", fmt.Sprintf("tenant-%02d/svc.caddyfile", i), fmt.Sprintf("route /svc%d/* {\n\trespond ok\n}", i))
	}
	start := time.Now()
	<-h.s.coldStart(context.Background(), time.Minute)
	elapsed := time.Since(start)

	cf, _ := os.ReadFile(h.s.caddyfilePath)
	if got := strings.Count(string(cf), "vars caddygee_project"); got != n {
		t.Fatalf("cold start serves %d of %d fragments:\n%s", got, n, cf)
	}
	// One at a time, the adapts alone take n × 0.2 s.
	if sequential := time.Duration(n) * 200 * time.Millisecond; elapsed > sequential/2 {
		t.Errorf("cold start with %d fragments took %s; checking them one at a time takes %s", n, elapsed.Round(time.Millisecond), sequential)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "base"))
	if runs := strings.Count(string(b), "x"); runs != 1 {
		t.Errorf("the empty site block was adapted %d times; it doesn't change, so once is enough", runs)
	}
}

func TestColdStartTimeoutStartsWithoutTenantRoutes(t *testing.T) {
	h := newSrvHarness(t)
	bin, _ := slowAdaptCaddy(t, "2")
	h.s.caddyBin = bin
	h.gcs.put("bucket", "tenant-a/orders.caddyfile", "route /orders/* {\n\trespond orders\n}")

	start := time.Now()
	ready := h.s.coldStart(context.Background(), 300*time.Millisecond)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("coldStart returned after %s with a 300ms timeout", d.Round(time.Millisecond))
	}
	cf, err := os.ReadFile(h.s.caddyfilePath)
	if err != nil {
		t.Fatalf("no Caddyfile once coldStart returned: %v", err)
	}
	if strings.Contains(string(cf), "tenant-a") || strings.Contains(string(cf), "/orders") {
		t.Errorf("the starting config serves a fragment that hasn't been checked:\n%s", cf)
	}
	for _, want := range []string{"handle /health {\n\t\trespond 503", "handle /deploy", "respond \"starting\" 503"} {
		if !strings.Contains(string(cf), want) {
			t.Errorf("starting config lacks %q:\n%s", want, cf)
		}
	}
	if err := h.s.validateCaddyfile(string(cf)); err != nil {
		t.Errorf("starting config doesn't load: %v", err)
	}

	select {
	case <-ready:
	case <-time.After(30 * time.Second):
		t.Fatal("the full config was never loaded after the checks finished")
	}
	if last := h.admin.last(); !strings.Contains(string(last), "tenant-a") {
		t.Errorf("after the checks finished, Caddy wasn't loaded with tenant-a's fragment: %s", last)
	}
	h.s.mu.Lock()
	fp := h.s.loadedFingerprint
	h.s.mu.Unlock()
	if fp == "" {
		t.Error("the loaded fingerprint isn't set, so the sync loop would reload for nothing")
	}
}

func TestDeployNotBlockedBySlowSync(t *testing.T) {
	h := newSrvHarness(t)
	dir := t.TempDir()
	// The first adapt of the marked fragment, which the sync runs, takes 4 s.
	h.s.caddyBin = srv2WrapCaddy(t, `in=$(cat)
case "$in" in *slow-sync-marker*) mkdir `+dir+`/once 2>/dev/null && { touch `+dir+`/started; sleep 4; };; esac
printf '%s\n' "$in" | exec "$REAL" "$@"
`)
	h.gcs.put("bucket", "tenant-slow/svc.caddyfile", "route /slow/* {\n\trespond slow-sync-marker\n}")

	syncDone := make(chan error, 1)
	go func() { syncDone <- h.s.syncOnce(context.Background()) }()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(filepath.Join(dir, "started")); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the sync never reached the slow fragment")
		}
		time.Sleep(20 * time.Millisecond)
	}

	start := time.Now()
	rec := h.deploy("tenant-new", "svc", "route /new/* {\n\trespond new\n}")
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("deploy during a sync: %d %s", rec.Code, rec.Body)
	}
	if elapsed > 3*time.Second {
		t.Errorf("deploy took %s while a sync was checking a slow fragment; the sync blocks /deploy", elapsed.Round(time.Millisecond))
	}
	select {
	case <-syncDone:
		t.Error("the sync finished before the deploy; the test didn't overlap them")
	default:
	}
	if err := <-syncDone; err != nil {
		t.Fatalf("sync: %v", err)
	}
	if last := h.admin.last(); !strings.Contains(string(last), "tenant-new") {
		t.Errorf("the sync, which listed the bucket before the deploy, replaced the deployed config: %s", last)
	}
	if err := h.s.syncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	last := string(h.admin.last())
	if !strings.Contains(last, "tenant-new") || !strings.Contains(last, "tenant-slow") {
		t.Errorf("the next sync doesn't serve both fragments: %s", last)
	}
}

func TestSyncDoesNotServePlanWithUnfinishedCheck(t *testing.T) {
	h := newSrvHarness(t)
	srv2MustDeploy(t, h, "tenant-a", "orders", "route /orders/* {\n\trespond orders\n}")
	srv2MustDeploy(t, h, "tenant-b", "stock", "route /stock/* {\n\trespond stock\n}")
	loads := h.admin.count()

	h.s.policyCache = nil
	h.s.caddyBin = srv2WrapCaddy(t, `in=$(cat)
case "$in" in *"respond stock"*) kill -9 $$;; esac
printf '%s\n' "$in" | exec "$REAL" "$@"
`)
	h.s.mu.Lock()
	h.s.loadedFingerprint = ""
	h.s.mu.Unlock()
	if err := h.s.syncOnce(context.Background()); err == nil {
		t.Error("sync succeeded although checking tenant-b's fragment was killed")
	}
	if h.admin.count() != loads {
		t.Errorf("sync loaded a config while tenant-b's fragment was unchecked, which drops it and frees /stock: %s", h.admin.last())
	}
}

func TestMergeLoadableDropsStaleFragmentsWithFewValidations(t *testing.T) {
	h := newSrvHarness(t)
	bin, counter := sys2CountValidations(t)
	h.s.caddyBin = bin
	var frags []storedFragment
	base := time.Unix(1_700_000_000, 0)
	for i := 0; i < 30; i++ {
		content := fmt.Sprintf("route /svc%d/* {\n\trespond ok\n}", i)
		if i == 7 || i == 21 {
			content = strings.ReplaceAll(staleFragment, "/legacy/", fmt.Sprintf("/legacy%d/", i))
		}
		frags = append(frags, storedFragment{name: fmt.Sprintf("tenant-%02d/svc.caddyfile", i), content: content, created: base.Add(time.Duration(i) * time.Second)})
	}
	plan := h.s.planFragments(frags)
	if _, err := h.s.mergeLoadable(&plan); err != nil {
		t.Fatal(err)
	}
	if len(plan.served) != 28 || plan.rejected["tenant-07/svc.caddyfile"] == "" || plan.rejected["tenant-21/svc.caddyfile"] == "" {
		t.Errorf("want the 28 loadable fragments served and the 2 stale ones rejected; served %d, rejected %v", len(plan.served), plan.rejected)
	}
	b, _ := os.ReadFile(counter)
	if runs := strings.Count(string(b), "x"); runs > 20 {
		t.Errorf("finding 2 stale fragments among 30 took %d validations", runs)
	}

	os.WriteFile(counter, nil, 0o644)
	plan = h.s.planFragments(frags)
	if _, err := h.s.mergeLoadable(&plan); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(counter); len(b) != 0 || len(plan.served) != 28 {
		t.Errorf("the same fragments were validated again (%d runs, %d served); the last result should be reused", strings.Count(string(b), "x"), len(plan.served))
	}
}

func (a *srvFakeAdmin) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.loads)
}

// A deploy that this instance serves after a sync listed the bucket, but
// before the sync finishes, must not be undone by the sync's older listing.
func TestSyncDoesNotUndoDeployServedAfterItsListing(t *testing.T) {
	h := newSrvHarness(t)
	srv2MustDeploy(t, h, "tenant-a", "orders", "route /orders/* {\n\trespond orders\n}")

	var armed atomic.Bool
	gcs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/b/bucket/o") && armed.CompareAndSwap(true, false) {
			rec := httptest.NewRecorder()
			h.gcs.handle(rec, r)
			srv2MustDeploy(t, h, "tenant-b", "stock", "route /stock/* {\n\trespond stock\n}")
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			w.Write(rec.Body.Bytes())
			return
		}
		h.gcs.handle(w, r)
	}))
	t.Cleanup(gcs.Close)
	t.Setenv("STORAGE_EMULATOR_HOST", strings.TrimPrefix(gcs.URL, "http://"))
	client, err := storage.NewClient(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	h.s.gcs = client

	h.s.mu.Lock()
	h.s.loadedFingerprint = ""
	h.s.mu.Unlock()
	armed.Store(true)
	if err := h.s.syncOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if armed.Load() {
		t.Fatal("the sync didn't list the bucket")
	}
	if last := h.admin.last(); !strings.Contains(string(last), "tenant-b") {
		t.Errorf("the sync loaded its listing from before tenant-b's deploy, dropping tenant-b's fragment: %s", last)
	}
}
