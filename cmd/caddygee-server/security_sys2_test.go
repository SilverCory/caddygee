package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"caddygee/internal/securitytest"
)

// sys2NoDNS makes every host name lookup in this process fail at once, so the
// upstream policy takes its lookup-error path without touching the network.
func sys2NoDNS(t testing.TB) {
	t.Helper()
	orig := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("sys2: DNS disabled in this test")
	}}
	t.Cleanup(func() { net.DefaultResolver = orig })
}

// ─── SYS-11: ID token audiences are first come, first served ─────────────────

func TestSecurity_SYS11_AudienceMustBeAssignedToTheProject(t *testing.T) {
	securitytest.Open(t, "SYS-11")
	sys2NoDNS(t)
	h := newSrvHarness(t)
	owners, err := parsePathOwners("tenant-a=https://orders-abc123-uc.a.run.app,tenant-a=https://svc.example.com")
	if err != nil {
		t.Fatal(err)
	}
	h.s.pathOwners = owners
	frag := func(aud, upstream string) string {
		return "route /evil/* {\n\tgoogle_auth " + aud + "\n\treverse_proxy " + upstream + "\n}"
	}
	for name, f := range map[string]string{
		// Cloud Run serves every service at two run.app URLs and accepts ID
		// tokens for either. The deterministic one is predictable from the
		// project number, region and service name.
		"second URL of tenant-a's assigned Cloud Run service": frag("https://orders-123456789.us-central1.run.app", "https://orders-123456789.us-central1.run.app"),
		"tenant-a's assigned audience with the default port":  frag("https://svc.example.com:443", "https://svc.example.com"),
		"the gateway's own audience":                          frag(h.s.audience, h.s.audience),
		"an audience no project is assigned":                  frag("https://payments-987654321.europe-west1.run.app", "https://payments-987654321.europe-west1.run.app"),
	} {
		t.Run(name, func(t *testing.T) {
			if rec := h.deploy("tenant-evil", "evil", f); rec.Code == http.StatusOK {
				t.Errorf("tenant-evil deployed google_auth for an audience CADDYGEE_PATH_OWNERS doesn't assign it; the gateway now mints its own ID token for that service on tenant-evil's route")
			}
		})
	}
}

// ─── SYS-12: mergeLoadable's work under the deploy lock grows with the bucket ─

// sys2CountValidations returns a caddy wrapper that counts `caddy validate`
// and `caddy adapt --validate` runs, and the file it counts them in.
func sys2CountValidations(t *testing.T) (bin, counter string) {
	t.Helper()
	real, _ := srvBinaries(t)
	dir := t.TempDir()
	counter = filepath.Join(dir, "count")
	bin = filepath.Join(dir, "caddy")
	script := "#!/bin/sh\nfor a in \"$@\"; do case \"$a\" in validate|--validate) echo x >> " + counter + ";; esac; done\nexec " + real + " \"$@\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, counter
}

// sys2DeployWithStaleFragment stores n loadable fragments and one that the
// current release can't load, then deploys one more fragment and returns
// how many times the deploy ran caddy's validation.
func sys2DeployWithStaleFragment(t *testing.T, n int) int {
	t.Helper()
	sys2NoDNS(t)
	h := newSrvHarness(t)
	bin, counter := sys2CountValidations(t)
	h.s.caddyBin = bin
	for i := 0; i < n; i++ {
		h.gcs.put("bucket", fmt.Sprintf("tenant-%02d/svc.caddyfile", i), fmt.Sprintf("route /svc%d/* {\n\trespond ok\n}", i))
	}
	// Deployed before AUTH-02 made base_path required; it no longer provisions.
	h.gcs.put("bucket", "tenant-old/legacy.caddyfile", "route /legacy/* {\n\tverify_api_key {\n\t\tapi_key_ref request.header.x-api-key\n\t}\n\trespond ok\n}")
	if rec := h.deploy("tenant-new", "svc", "route /new/* {\n\trespond ok\n}"); rec.Code != http.StatusOK {
		t.Fatalf("deploy with %d stored fragments: %d %s", n, rec.Code, rec.Body)
	}
	b, _ := os.ReadFile(counter)
	return strings.Count(string(b), "x")
}

func TestSecurity_SYS12_DeployWorkUnderLockDoesNotGrowWithBucket(t *testing.T) {
	securitytest.Open(t, "SYS-12")
	small := sys2DeployWithStaleFragment(t, 4)
	large := sys2DeployWithStaleFragment(t, 24)
	t.Logf("caddy validations per deploy: %d with 5 stored fragments, %d with 25", small, large)
	if large-small > 6 {
		t.Errorf("one stale fragment makes every deploy validate the config once per stored fragment (%d runs with 5 fragments, %d with 25) while holding the %s deploy lock; with a few hundred fragments a deploy outlives the lock", small, large, deployLockTTL)
	}
}

// ─── Fuzz targets ────────────────────────────────────────────────────────────

// FuzzSYS2PlanServesDisjointClaims holds the gateway's isolation invariant
// for any set of stored fragments: the plan never serves two fragments of
// different projects whose path claims overlap or which share an ID token
// audience, and never serves a claim CADDYGEE_PATH_OWNERS gives another
// project. Each spec line is "<project> <path pattern> [<audience>] [<age>]".
func FuzzSYS2PlanServesDisjointClaims(f *testing.F) {
	f.Add("a /orders\nb /orders/admin\nc /payments https://svc.example.com\nb /pay* https://svc.example.com", "c=/payments")
	f.Add("a /orders* 1\nb /orders-x 0\na /x https://h.example 5\nb /y https://h.example 2", "")
	f.Add("a /deploy-x\nb /deploy-x/y\nc /Z\na /z", "b=https://h.example,a=/q")
	f.Fuzz(func(t *testing.T, spec, owners string) {
		s := &deployServer{policyCache: map[string]policyResult{}}
		if o, err := parsePathOwners(owners); err == nil {
			s.pathOwners = o
		}
		base := time.Unix(1_700_000_000, 0)
		var frags []storedFragment
		for i, line := range strings.Split(spec, "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 || i >= 12 {
				continue
			}
			c, ok := claimOf(fields[1])
			if !ok {
				continue
			}
			claims := fragmentClaims{paths: []pathClaim{c}}
			age := 0
			for _, x := range fields[2:] {
				if aud, ok := sys2Audience(x); ok {
					claims.audiences = append(claims.audiences, aud)
				} else if _, err := fmt.Sscan(x, &age); err != nil {
					age = 0
				}
			}
			content := fmt.Sprintf("fragment %d", i)
			s.policyCache[hashOf(content)] = policyResult{claims: claims}
			frags = append(frags, storedFragment{
				name:    fmt.Sprintf("p-%s/svc%d.caddyfile", fields[0], i),
				content: content,
				created: base.Add(-time.Duration(age%100) * time.Minute),
			})
		}
		plan := s.planFragments(frags)
		type served struct {
			project string
			claims  fragmentClaims
		}
		var all []served
		for name, c := range plan.served {
			p, _, _ := strings.Cut(name, "/")
			all = append(all, served{p, c})
			for _, o := range s.pathOwners {
				for _, pc := range c.paths {
					if o.conflicts(p, pc) {
						t.Errorf("%s serves %s, which CADDYGEE_PATH_OWNERS gives %s", name, pc, o.project)
					}
				}
				for _, a := range c.audiences {
					if o.conflictsAudience(p, a) {
						t.Errorf("%s uses audience %s, which CADDYGEE_PATH_OWNERS gives %s", name, a, o.project)
					}
				}
			}
		}
		for i := range all {
			for j := i + 1; j < len(all); j++ {
				x, y := all[i], all[j]
				if x.project == y.project {
					continue
				}
				for _, a := range x.claims.paths {
					for _, b := range y.claims.paths {
						if a.overlaps(b) {
							t.Errorf("projects %s and %s are both served overlapping paths %s and %s", x.project, y.project, a, b)
						}
					}
				}
				for _, a := range x.claims.audiences {
					for _, b := range y.claims.audiences {
						if a == b {
							t.Errorf("projects %s and %s are both served audience %s", x.project, y.project, a)
						}
					}
				}
			}
		}
	})
}

// sys2Audience normalises an audience as CADDYGEE_PATH_OWNERS does.
func sys2Audience(s string) (string, bool) {
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		return "", false
	}
	o, err := parsePathOwners("x=" + s)
	if err != nil || len(o) != 1 {
		return "", false
	}
	return o[0].audience, true
}

// FuzzSYS2OwnerHandlesAreMutuallyExclusive holds that two path claims the
// ownership check treats as disjoint produce handle-block matchers that never
// both match a request the path guard lets through. The handle blocks are
// what keep one tenant's routes from another tenant's requests. Patterns
// with glob or escape characters are left to SRV-12.
func FuzzSYS2OwnerHandlesAreMutuallyExclusive(f *testing.F) {
	for _, s := range [][3]string{
		{"/orders", "/orders-admin", "/orders-admin/x"},
		{"/orders*", "/payments", "/ordersx"},
		{"/orders/admin", "/orders-v2*", "/orders/admin/x"},
		{"/a", "/deploy", "/deploy"},
		{"/ORDERS", "/payments", "/orders/list"},
		{"/x/", "/x2", "/x/"},
		{"//x", "/x", "/x/y"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	f.Fuzz(func(t *testing.T, p1, p2, target string) {
		if strings.ContainsAny(p1+p2, "[]?%\\{}") {
			return
		}
		c1, ok1 := claimOf(p1)
		c2, ok2 := claimOf(p2)
		if !ok1 || !ok2 || c1.overlaps(c2) {
			return
		}
		req, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET " + target + " HTTP/1.1\r\nHost: gateway.example.com\r\n\r\n")))
		if err != nil || sys2Ambiguous(req) {
			return
		}
		req = req.WithContext(context.WithValue(req.Context(), caddy.ReplacerCtxKey, caddy.NewReplacer()))
		match := func(c pathClaim) bool {
			m := caddyhttp.MatchPath(c.matchers())
			_ = m.Provision(caddy.Context{})
			ok, _ := m.MatchWithError(req)
			return ok
		}
		if match(c1) && match(c2) {
			t.Errorf("request %q matches the handle blocks of both %s and %s, which the ownership check treats as disjoint", target, c1, c2)
		}
	})
}

// sys2Ambiguous mirrors reject_ambiguous_path, which answers 400 before any
// handle block runs.
func sys2Ambiguous(r *http.Request) bool {
	raw := strings.ToLower(r.RequestURI)
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	for _, enc := range []string{"%2f", "%5c", "%2e"} {
		if strings.Contains(raw, enc) {
			return true
		}
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/") {
		return true
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c == '\\' || c < 0x20 || c == 0x7f {
			return true
		}
	}
	c := path.Clean(p)
	if c != "/" && strings.HasSuffix(p, "/") {
		c += "/"
	}
	return c != p
}
