// Command caddygee-server is the caddygee deploy endpoint.
//
// It exposes a /deploy HTTP endpoint that accepts an authenticated Caddyfile
// fragment, validates it, stores it in GCS, merges all fragments, and hot-reloads
// the running Caddy instance via its local admin API.
//
// On startup it fetches all stored fragments from GCS, merges them, and writes
// the merged Caddyfile to disk before starting Caddy as a subprocess.
//
// Environment variables:
//
//	CONFIG_BUCKET       GCS bucket name holding fragment files (required)
//	DEPLOY_PORT         HTTP port for the deploy endpoint (default: 9090)
//	CADDY_ADMIN         Caddy admin API address (default: unix//tmp/caddygee-admin.sock)
//	CADDYGEE_PATH_OWNERS Path prefixes assigned to projects, "project=/prefix,..." (optional; unassigned prefixes go to the first project to route them)
//
// `caddygee-server migrate` sets the owning project on Firestore data; see
// migrate.go. `caddygee-server check` reports which fragments in CONFIG_BUCKET would be
// served, and why the rest wouldn't, without changing anything.
//
//	CADDYFILE_PATH      Path to write the merged Caddyfile (default: /etc/caddy/Caddyfile)
//	LISTEN_ADDRESS      Caddy listen address passed to the merger (default: :8080)
//	TRUSTED_PROXIES     Space-separated CIDR ranges for trusted_proxies (default: GCP LB ranges)
//	FIRESTORE_PROJECT_ID  Project for the Caddy firestore app (default: detected from the metadata server)
//	FIRESTORE_DATABASE_ID Firestore database (default: "(default)")
//	DEBUG_SIGNING_KEY   HMAC signing key for debug token issuance/verification (optional)
//	CADDYGEE_ALLOWED_CALLERS Comma- or space-separated service account emails allowed to call /deploy (required; unset = nobody)
//	CONFIG_SYNC_INTERVAL How often each instance checks GCS for fragment changes (default: 30s, 0 disables)
//	COLD_START_TIMEOUT  How long cold start checks fragments before starting Caddy without tenant routes (default: 20s)
//	DEBUG_ALLOWED_EMAIL If set, only this OIDC email may call /debug-token endpoints (optional)
//
// API key management endpoints (/developers, /apps, /products) require Firestore
// (initialised automatically when CONFIG_BUCKET is set).
package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"cloud.google.com/go/compute/metadata"
	"cloud.google.com/go/firestore"
	"cloud.google.com/go/storage"
	"google.golang.org/api/idtoken"

	"caddygee/internal/deployclient"
	"caddygee/internal/transpiler"
	"caddygee/modules/apigeecompat"
)

func main() {
	bucket := os.Getenv("CONFIG_BUCKET")
	audience := os.Getenv("CADDYGEE_AUDIENCE")
	port := envOr("DEPLOY_PORT", "9090")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		log.Fatalf("DEPLOY_PORT %q is not a port number", port)
	}
	adminAddr := envOr("CADDY_ADMIN", defaultAdminAddr)
	caddyfilePath := envOr("CADDYFILE_PATH", "/etc/caddy/Caddyfile")
	listenAddr := envOr("LISTEN_ADDRESS", ":8080")
	caddyBinPath := envOr("CADDY_BIN", "caddy")

	var trustedProxies []string
	if raw := os.Getenv("TRUSTED_PROXIES"); raw != "" {
		for _, cidr := range strings.Fields(raw) {
			trustedProxies = append(trustedProxies, cidr)
		}
	}

	srv := &deployServer{
		bucket:            bucket,
		audience:          audience,
		adminAddr:         adminAddr,
		caddyfilePath:     caddyfilePath,
		listenAddr:        listenAddr,
		deployAddr:        "127.0.0.1:" + port,
		trustedProxies:    trustedProxies,
		httpClient:        adminHTTPClient(adminAddr),
		caddyBin:          caddyBinPath,
		debugAllowedEmail: os.Getenv("DEBUG_ALLOWED_EMAIL"),
	}

	srv.allowedCallers = parseAllowedCallers(os.Getenv("CADDYGEE_ALLOWED_CALLERS"))
	srv.adminCallers = parseAllowedCallers(os.Getenv("CADDYGEE_ADMIN_CALLERS"))
	if len(srv.allowedCallers) == 0 && os.Getenv("CADDYGEE_BYPASS_AUTH") != "1" {
		log.Printf("WARNING: CADDYGEE_ALLOWED_CALLERS is not set — /deploy rejects every caller until it lists the deploying service accounts")
	}

	if key := os.Getenv("DEBUG_SIGNING_KEY"); key != "" {
		srv.debugSigningKey = []byte(key)
	}

	// CADDYGEE_BYPASS_AUTH=1 skips OIDC verification; the project ID is taken
	// from the X-Project-ID header instead. Only for integration testing.
	if os.Getenv("CADDYGEE_BYPASS_AUTH") == "1" {
		log.Printf("WARNING: auth bypass enabled (CADDYGEE_BYPASS_AUTH=1) — testing only")
		srv.verifyToken = bypassAuth
	}

	srv.upstreams = upstreamPolicy{reservedPorts: map[string]bool{port: true}}
	if _, p, err := net.SplitHostPort(adminAddr); err == nil {
		srv.upstreams.reservedPorts[p] = true
	}
	if os.Getenv("CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS") == "1" {
		if os.Getenv("K_SERVICE") != "" {
			log.Fatal("CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS is for tests and can't be set on Cloud Run")
		}
		log.Printf("WARNING: fragments may proxy to loopback (CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS=1) — testing only")
		srv.upstreams.allowLoopback = true
	}

	owners, err := parsePathOwners(os.Getenv("CADDYGEE_PATH_OWNERS"))
	if err != nil {
		log.Fatal(err)
	}
	srv.pathOwners = owners

	ctx := context.Background()

	if len(os.Args) > 1 && os.Args[1] == "check" {
		os.Exit(srv.runCheck(ctx, os.Stdout))
	}
	if len(os.Args) > 1 && os.Args[1] == "migrate" {
		os.Exit(runMigrate(ctx, os.Args[2:], os.Stdout))
	}

	srv.firestoreProject, srv.firestoreDatabase = resolveFirestoreProject(ctx)

	// The admin API and debug blocklist use the database the gateway reads,
	// or keys they create would never be found.
	if srv.firestoreProject != "" && (bucket != "" || len(srv.debugSigningKey) > 0) {
		database := srv.firestoreDatabase
		if database == "" {
			database = firestore.DefaultDatabaseID
		}
		if fsClient, err := firestore.NewClientWithDatabase(ctx, srv.firestoreProject, database); err != nil {
			log.Printf("WARNING: Firestore client unavailable — API key management disabled, debug blocklist will use DEBUG_BLOCKLIST only: %v", err)
		} else {
			srv.fsClient = fsClient
		}
	}

	if bucket == "" {
		log.Printf("WARNING: CONFIG_BUCKET not set — running in fallback mode (no GCS, /deploy disabled)")
		srv.writeFallbackCaddyfile()
	} else {
		gcs, err := storage.NewClient(ctx)
		if err != nil {
			log.Printf("WARNING: creating GCS client failed: %v — running in fallback mode", err)
			srv.writeFallbackCaddyfile()
		} else {
			srv.gcs = gcs
			ready := srv.coldStart(ctx, coldStartTimeout())
			if interval := syncInterval(); interval > 0 {
				go func() {
					<-ready
					srv.runSync(ctx, interval)
				}()
			} else {
				log.Printf("WARNING: CONFIG_SYNC_INTERVAL=0 — only the instance that serves a /deploy will reload")
			}
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/deploy", srv.handleDeploy)
	mux.HandleFunc("/debug-token", srv.handleDebugToken)
	mux.HandleFunc("/debug-token/revoke", srv.handleRevokeDebugToken)
	srv.registerAPIKeyRoutes(mux)
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Only Caddy (its /deploy route) and processes in the container reach the
	// deploy server; the admin and debug-token endpoints aren't public.
	log.Printf("caddygee-server listening on 127.0.0.1:%s", port)
	if err := http.ListenAndServe("127.0.0.1:"+port, mux); err != nil {
		log.Fatalf("server: %v", err)
	}
}

// verifyTokenFunc validates an OIDC Bearer token and returns the caller's GCP project ID.
// It mirrors the signature of idtoken.Validate for testability.
type verifyTokenFunc func(ctx context.Context, token, audience string) (projectID string, err error)

// bypassAuth skips OIDC validation and uses the raw token value as the project ID.
// Only used when CADDYGEE_BYPASS_AUTH=1 (integration testing).
func bypassAuth(_ context.Context, token, _ string) (string, error) {
	if token == "" {
		return "", fmt.Errorf("bypass auth: token (project ID) is empty")
	}
	return token, nil
}

type deployServer struct {
	bucket            string
	audience          string // SEC-1: expected OIDC audience (Cloud Run service URL)
	adminAddr         string
	caddyfilePath     string
	listenAddr        string
	deployAddr        string // where Caddy forwards /deploy
	trustedProxies    []string
	firestoreProject  string // emitted as firestore_app; empty = verify_api_key fails closed
	firestoreDatabase string
	gcs               *storage.Client
	httpClient        *http.Client    // HIGH-1: shared client with timeout for admin API calls
	verifyToken       verifyTokenFunc // nil → uses idtoken.Validate
	caddyBin          string          // path to caddy binary; defaults to "caddy"
	mu                sync.Mutex      // serialises deploys and syncs
	loadedFingerprint string          // fingerprintOf the bucket when Caddy was last loaded; guarded by mu
	loadedHash        string          // hashOf the Caddyfile Caddy is running; guarded by mu
	loadGen           uint64          // counts loads into Caddy, so a sync can tell one happened while it worked; guarded by mu
	allowedCallers    map[string]bool // CADDYGEE_ALLOWED_CALLERS; empty = nobody
	adminCallers      map[string]bool // CADDYGEE_ADMIN_CALLERS: operators allowed to manage any project's API keys
	policyMu          sync.Mutex
	policyCache       map[string]policyResult // checkFragment results by fragment hash; guarded by policyMu
	pathOwners        []pathOwner             // CADDYGEE_PATH_OWNERS
	upstreams         upstreamPolicy

	baselineMu sync.Mutex
	baseline   []byte // baselineJSON, once adapted

	loadableMu      sync.Mutex
	loadableKeyHash string         // the served fragments mergeLoadable last decided on
	loadableLast    loadableResult // and what it decided

	// Debug token issuance.
	debugSigningKey   []byte            // from DEBUG_SIGNING_KEY; nil = endpoint disabled
	debugAllowedEmail string            // from DEBUG_ALLOWED_EMAIL; empty = any authenticated caller
	fsClient          *firestore.Client // nil when Firestore not available
}

func (s *deployServer) caddy() string {
	if s.caddyBin != "" {
		return s.caddyBin
	}
	return "caddy"
}

// handleDeploy handles GET, POST and DELETE /deploy.
//
// Request:
//
//	Authorization: Bearer <Google OIDC ID token>
//	X-Service-Name: <service-name>   (e.g. "profile-api-v2")
//	Body: <Caddyfile fragment>       (POST only)
//
// The caller's project is extracted from the OIDC token's service account email.
// The fragment is stored at gs://<bucket>/<project-id>/<service-name>.caddyfile.
// POST creates or replaces it; DELETE removes it (404 if it doesn't exist).
// GET lists the caller's fragments with their SHA-256, so clients can skip
// unchanged ones without read access to the bucket.
func (s *deployServer) handleDeploy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost && r.Method != http.MethodDelete {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.gcs == nil || s.bucket == "" {
		http.Error(w, "deploy endpoint disabled: CONFIG_BUCKET not configured", http.StatusServiceUnavailable)
		return
	}
	if s.audience == "" {
		http.Error(w, "deploy endpoint disabled: CADDYGEE_AUDIENCE not configured", http.StatusServiceUnavailable)
		return
	}

	// --- Auth: verify Google OIDC ID token ---
	projectID, err := s.verifyIDToken(r)
	if err != nil {
		log.Printf("deploy auth failed: %v", err)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if r.Method == http.MethodGet {
		s.listCallerFragments(w, r, projectID)
		return
	}

	serviceName := r.Header.Get("X-Service-Name")
	if serviceName == "" {
		http.Error(w, "X-Service-Name header required", http.StatusBadRequest)
		return
	}
	// MEDIUM-1: Strict allowlist — prevents path traversal and injection.
	if !deployclient.ServiceNameRE.MatchString(serviceName) {
		http.Error(w, "X-Service-Name must match [a-z0-9][a-z0-9_-]{0,62}", http.StatusBadRequest)
		return
	}
	objName := fmt.Sprintf("%s/%s.caddyfile", projectID, serviceName)

	var fragment *string
	if r.Method == http.MethodPost {
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20)) // 1 MiB max
		if err != nil {
			http.Error(w, "reading body", http.StatusBadRequest)
			return
		}
		if len(bytes.TrimSpace(body)) == 0 {
			http.Error(w, "empty fragment", http.StatusBadRequest)
			return
		}
		str := string(body)
		fragment = &str
	}

	// --- Gate 0: the fragment policy ---
	if fragment != nil {
		claims, err := s.checkFragment(*fragment)
		if err == nil {
			err = checkClaimsSize(claims)
		}
		if err != nil {
			log.Printf("gate0 policy rejected %s: %v", objName, err)
			if isPolicyErr(err) {
				http.Error(w, err.Error(), http.StatusBadRequest)
			} else {
				http.Error(w, "fragment check failed", http.StatusInternalServerError)
			}
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	ctx := r.Context()

	// --- Gate 1: validate fragment in isolation ---
	if fragment != nil {
		if err := s.validateFragment(*fragment, s.listenAddr); err != nil {
			log.Printf("gate1 validation failed for %s: %v", objName, err)
			http.Error(w, "fragment validation failed; check it with caddygee-cli transpile and caddy validate", http.StatusBadRequest)
			return
		}
	}

	// Held from reading the bucket until the fragment is stored, so the
	// bucket can't change on another instance in between.
	unlock, err := s.lockBucket(ctx)
	if err != nil {
		log.Printf("deploy lock for %s: %v", objName, err)
		http.Error(w, "another deploy is in progress; retry", http.StatusServiceUnavailable)
		return
	}
	defer unlock()

	// --- Gate 2: validate merged config ---
	merged, claimed, err := s.buildMergedCaddyfile(ctx, objName, fragment)
	if errors.Is(err, errFragmentNotFound) {
		http.Error(w, "fragment not found", http.StatusNotFound)
		return
	}
	if errors.Is(err, errNotLoadable) {
		log.Printf("gate2 validation failed for %s: %v", objName, err)
		http.Error(w, "fragment can't be loaded with the deployed config", http.StatusUnprocessableEntity)
		return
	}
	if isPolicyErr(err) {
		log.Printf("gate2 ownership rejected %s: %v", objName, err)
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err != nil {
		log.Printf("gate2 merge failed for %s: %v", objName, err)
		http.Error(w, "merging fragments failed", http.StatusUnprocessableEntity)
		return
	}

	// --- Gate 3: hot-reload Caddy ---
	if err := s.caddyLoad(merged); err != nil {
		log.Printf("gate3 caddy reload failed for %s: %v", objName, err)
		http.Error(w, "caddy reload failed", http.StatusServiceUnavailable)
		return
	}
	s.loadGen++

	// --- Persist to GCS only after successful reload ---
	// Other instances only see the change through GCS, so a failed write is a
	// failed deploy. Clearing the fingerprint makes the next sync put this
	// instance back in step with the bucket.
	if fragment != nil {
		err = s.putGCS(ctx, objName, []byte(*fragment), claimed)
	} else {
		err = s.gcs.Bucket(s.bucket).Object(objName).Delete(ctx)
	}
	if err != nil {
		s.loadedFingerprint = ""
		log.Printf("GCS write failed for %s: %v", objName, err)
		http.Error(w, "storing fragment failed; retry", http.StatusInternalServerError)
		return
	}
	s.loadedHash = hashOf(merged)

	if err := os.WriteFile(s.caddyfilePath, []byte(merged), 0o644); err != nil {
		log.Printf("WARNING: could not update Caddyfile on disk: %v", err)
	}

	if fragment != nil {
		log.Printf("deployed %s successfully", objName)
	} else {
		log.Printf("removed %s successfully", objName)
	}
	w.WriteHeader(http.StatusOK)
}

// handleDebugToken handles POST /debug-token.
// Requires the same Google OIDC auth as /deploy.
// Returns a new HMAC-signed debug token bound to the caller's OIDC subject.
func (s *deployServer) handleDebugToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if len(s.debugSigningKey) == 0 {
		http.Error(w, "debug token issuance not configured (DEBUG_SIGNING_KEY not set)", http.StatusServiceUnavailable)
		return
	}
	email, sub, err := s.verifyDebugCaller(r)
	if err == nil {
		_, err = s.verifyAdminCaller(r)
	}
	if err != nil {
		log.Printf("debug-token auth failed: %v", err)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token, err := apigeecompat.IssueDebugToken(s.debugSigningKey, sub)
	if err != nil {
		log.Printf("debug-token issue failed: %v", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// Extract just the ID portion (first segment) for logging.
	id := token[:strings.IndexByte(token, '.')]
	log.Printf("issued debug token id=%s caller=%s", id, email)
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintln(w, token)
}

// handleRevokeDebugToken handles POST /debug-token/revoke.
// Requires the same Google OIDC auth as /deploy.
// Adds the given token ID to the Firestore debug_blocklist collection.
func (s *deployServer) handleRevokeDebugToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if len(s.debugSigningKey) == 0 {
		http.Error(w, "debug token management not configured (DEBUG_SIGNING_KEY not set)", http.StatusServiceUnavailable)
		return
	}
	caller, err := s.verifyAdminCaller(r)
	email := caller.email
	if err != nil {
		log.Printf("debug-token/revoke auth failed: %v", err)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	id := strings.TrimSpace(r.FormValue("id"))
	if id == "" {
		http.Error(w, "id field required", http.StatusBadRequest)
		return
	}
	if s.fsClient == nil {
		http.Error(w, "Firestore not configured — set DEBUG_BLOCKLIST env var and restart to revoke tokens", http.StatusServiceUnavailable)
		return
	}
	_, err = s.fsClient.Collection("debug_blocklist").Doc(id).Set(r.Context(), map[string]interface{}{
		"revoked_by": email,
		"revoked_at": time.Now().UTC(),
	})
	if err != nil {
		log.Printf("debug-token/revoke Firestore write failed id=%s: %v", id, err)
		http.Error(w, "failed to revoke token", http.StatusInternalServerError)
		return
	}
	log.Printf("revoked debug token id=%s by=%s", id, email)
	w.WriteHeader(http.StatusNoContent)
}

// verifyDebugCaller authenticates a /debug-token or /debug-token/revoke request
// using the same OIDC flow as /deploy. Returns the caller's email and OIDC subject.
// If DEBUG_ALLOWED_EMAIL is set, the email must match.
func (s *deployServer) verifyDebugCaller(r *http.Request) (email, sub string, err error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return "", "", fmt.Errorf("missing Bearer token")
	}
	token := strings.TrimPrefix(auth, "Bearer ")

	if s.verifyToken != nil {
		// In bypass mode, verifyToken returns a project ID, not sub/email.
		// Treat the project ID as both email and sub for testing purposes.
		projectID, verifyErr := s.verifyToken(r.Context(), token, s.audience)
		if verifyErr != nil {
			return "", "", verifyErr
		}
		return projectID, projectID, nil
	}

	p, verifyErr := idtoken.Validate(r.Context(), token, s.audience)
	if verifyErr != nil {
		return "", "", fmt.Errorf("OIDC token validation: %w", verifyErr)
	}

	email, _ = p.Claims["email"].(string)
	sub, _ = p.Claims["sub"].(string)
	if email == "" || sub == "" {
		return "", "", fmt.Errorf("missing email or sub claim in token")
	}
	if s.debugAllowedEmail != "" && email != s.debugAllowedEmail {
		return "", "", fmt.Errorf("caller %q is not in DEBUG_ALLOWED_EMAIL", email)
	}
	return email, sub, nil
}

// verifyIDToken validates the Bearer token in Authorization, verifies its
// audience matches s.audience (SEC-1/SEC-3), and returns the caller's GCP
// project ID extracted from the service account email.
func (s *deployServer) verifyIDToken(r *http.Request) (string, error) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		return "", fmt.Errorf("missing Bearer token")
	}
	token := strings.TrimPrefix(auth, "Bearer ")

	if s.verifyToken != nil {
		return s.verifyToken(r.Context(), token, s.audience)
	}

	// idtoken.Validate fetches Google's public keys and verifies signature,
	// expiry, issuer (accounts.google.com), AND audience — no SSRF possible.
	payload, err := idtoken.Validate(r.Context(), token, s.audience)
	if err != nil {
		return "", fmt.Errorf("OIDC token validation: %w", err)
	}

	email, _ := payload.Claims["email"].(string)
	if email == "" {
		return "", fmt.Errorf("no email claim in token")
	}
	if !s.callerAllowed(email) {
		return "", fmt.Errorf("caller %q not in CADDYGEE_ALLOWED_CALLERS", email)
	}

	// Service account email format: name@project-id.iam.gserviceaccount.com
	projectID := extractProjectFromEmail(email)
	if projectID == "" {
		return "", fmt.Errorf("could not extract project from email %q", email)
	}
	return projectID, nil
}

// extractProjectFromEmail parses the project ID from a service account email.
// Format: <name>@<project-id>.iam.gserviceaccount.com
func extractProjectFromEmail(email string) string {
	at := strings.Index(email, "@")
	if at < 0 {
		return ""
	}
	domain := email[at+1:]
	const suffix = ".iam.gserviceaccount.com"
	if !strings.HasSuffix(domain, suffix) {
		return ""
	}
	return strings.TrimSuffix(domain, suffix)
}

// validateFragment wraps the fragment in a minimal server block and runs
// `caddy adapt --adapter caddygee --validate` to check syntax and provisioning.
func (s *deployServer) validateFragment(fragment, listenAddr string) error {
	wrapped := fmt.Sprintf("%s {\n%s\n}\n", listenAddr, fragment)
	return s.validateCaddyfile(wrapped)
}

// validateCaddyfile runs `caddy adapt --adapter caddygee --validate` on content.
func (s *deployServer) validateCaddyfile(content string) error {
	ctx, cancel := context.WithTimeout(context.Background(), caddyTimeout)
	defer cancel()
	out, errOut, err := runCaddy(ctx, s.caddy(), content, "adapt", "--config", "-", "--adapter", "caddygee", "--validate")
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)+string(errOut)))
	}
	return nil
}

// buildMergedCaddyfile merges the bucket's fragments with the fragment for
// objName replaced by newFragment, or removed when newFragment is nil. For a
// new fragment it also returns when each of its claims was made, to store
// with it (claimsMetadataKey).
func (s *deployServer) buildMergedCaddyfile(ctx context.Context, objName string, newFragment *string) (string, map[string]time.Time, error) {
	attrs, err := s.listFragmentAttrs(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("listing GCS fragments: %w", err)
	}
	fragments, err := s.readFragments(ctx, attrs)
	if err != nil {
		return "", nil, fmt.Errorf("reading GCS fragments: %w", err)
	}
	stored := storedFragments(attrs, fragments)
	// Checked concurrently up front, so claimTimes and planFragments find them cached.
	contents := make([]string, 0, len(stored)+1)
	for _, f := range stored {
		contents = append(contents, f.content)
	}
	if newFragment != nil {
		contents = append(contents, *newFragment)
	}
	s.checkFragments(contents)
	var updated []storedFragment
	found := false
	for _, f := range stored {
		if f.name == objName {
			found = true
			continue
		}
		updated = append(updated, f)
	}
	if newFragment == nil && !found {
		return "", nil, errFragmentNotFound
	}
	var claimed map[string]time.Time
	if newFragment != nil {
		claims, err := s.checkFragment(*newFragment)
		if err != nil {
			return "", nil, err
		}
		project, _, _ := strings.Cut(objName, "/")
		claimed = s.claimTimes(project, claims, stored, time.Now())
		f := storedFragment{name: objName, content: *newFragment, claimed: claimed}
		f.created = f.latest()
		updated = append(updated, f)
	}

	plan := s.planFragments(updated)
	if newFragment != nil {
		if reason, ok := plan.rejected[objName]; ok {
			return "", nil, &errPolicy{reason: strings.TrimPrefix(reason, "fragment not allowed: ")}
		}
	}
	// Other fragments that no longer load are left out, as at cold start, so
	// they don't block this deploy.
	merged, err := s.mergeLoadable(&plan)
	if err != nil {
		return "", nil, err
	}
	if newFragment != nil {
		if reason, ok := plan.rejected[objName]; ok {
			return "", nil, fmt.Errorf("%w: %s", errNotLoadable, reason)
		}
	}
	plan.logRejected(log.Printf)
	return merged, claimed, nil
}

var (
	errFragmentNotFound = errors.New("fragment not found")
	errNotLoadable      = errors.New("fragment can't be loaded with the deployed config")
)

// buildCaddyfile reads every stored fragment and returns the merged
// Caddyfile and the fingerprint of the objects it was built from. An empty
// bucket still yields a config with the /deploy route, so the first fragment
// can be deployed.
func (s *deployServer) buildCaddyfile(ctx context.Context) (merged, fp string, n int, err error) {
	attrs, err := s.listFragmentAttrs(ctx)
	if err != nil {
		return "", "", 0, fmt.Errorf("listing GCS fragments: %w", err)
	}
	fragments, err := s.readFragments(ctx, attrs)
	if err != nil {
		return "", "", 0, fmt.Errorf("reading GCS fragments: %w", err)
	}
	plan := s.planFragments(storedFragments(attrs, fragments))
	merged, err = s.mergeLoadable(&plan)
	plan.logRejected(log.Printf)
	if err != nil {
		return "", "", 0, err
	}
	return merged, fingerprintOf(attrs), len(fragments), nil
}

// buildAndWriteCaddyfile builds the Caddyfile from the bucket and writes it
// for Caddy to start with.
func (s *deployServer) buildAndWriteCaddyfile(ctx context.Context) error {
	merged, fp, n, err := s.buildCaddyfile(ctx)
	if err != nil {
		return err
	}
	if err := s.writeCaddyfile(merged); err != nil {
		return err
	}
	s.mu.Lock()
	s.loadedFingerprint = fp
	s.loadedHash = hashOf(merged)
	s.mu.Unlock()
	log.Printf("cold start: merged %d fragment(s)", n)
	return nil
}

// writeCaddyfile replaces the file by renaming, since entrypoint.sh starts
// Caddy as soon as the file exists.
func (s *deployServer) writeCaddyfile(content string) error {
	if err := os.MkdirAll(filepath.Dir(s.caddyfilePath), 0o755); err != nil {
		return err
	}
	tmp := s.caddyfilePath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, s.caddyfilePath)
}

func (s *deployServer) writeFallbackCaddyfile() {
	content := fmt.Sprintf(`{
	admin %s
	auto_https off
}`, s.adminAddr) + fmt.Sprintf(`

%s {
	handle /health {
		respond 200
	}
	handle {
		respond "no routes configured" 503
	}
}
`, s.listenAddr)
	_ = s.writeCaddyfile(content)
}

// caddyLoad sends a new Caddyfile to the Caddy admin API for hot reload.
// Caddy auto-rolls back if the config is rejected.
func (s *deployServer) caddyLoad(caddyfile string) error {
	// Convert Caddyfile to JSON first via caddy adapt.
	ctx, cancel := context.WithTimeout(context.Background(), caddyTimeout)
	defer cancel()
	jsonBytes, errOut, err := runCaddy(ctx, s.caddy(), caddyfile, "adapt", "--config", "-", "--adapter", "caddygee")
	if err != nil {
		return fmt.Errorf("caddy adapt: %w: %s", err, strings.TrimSpace(string(errOut)))
	}

	url := adminURL(s.adminAddr) + "/load"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(jsonBytes))
	if err != nil {
		return fmt.Errorf("building admin API request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.httpClient.Do(req) // HIGH-1: uses client with 30s timeout
	if err != nil {
		return fmt.Errorf("POST %s: %w", url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("caddy /load returned %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// putGCS writes content to gs://<bucket>/<objName>, with its claim times.
func (s *deployServer) putGCS(ctx context.Context, objName string, content []byte, claimed map[string]time.Time) error {
	wc := s.gcs.Bucket(s.bucket).Object(objName).NewWriter(ctx)
	wc.ContentType = "text/plain"
	wc.Metadata = map[string]string{
		"updated":         time.Now().UTC().Format(time.RFC3339),
		claimsMetadataKey: encodeClaimTimes(claimed),
	}
	if _, err := wc.Write(content); err != nil {
		wc.Close()
		return err
	}
	return wc.Close()
}

func mustEnv(key string) string {
	v := os.Getenv(key)
	if v == "" {
		log.Fatalf("required environment variable %s is not set", key)
	}
	return v
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// mergeOptions is shared by cold start and /deploy so both produce the same global block.
func (s *deployServer) mergeOptions() transpiler.Options {
	return transpiler.Options{
		CloudRun:            true,
		ListenAddress:       s.listenAddr,
		TrustedProxies:      s.trustedProxies,
		AdminAddress:        s.adminAddr,
		DeployAddress:       s.deployAddr,
		LogLevel:            os.Getenv("CADDY_LOG_LEVEL"),
		FirestoreProjectID:  s.firestoreProject,
		FirestoreDatabaseID: s.firestoreDatabase,
	}
}

// resolveFirestoreProject picks the project for the Caddy firestore app. The
// global block is owned by this server, not by fragments, so it must be set here.
// Values the transpiler would drop are rejected here so the omission is logged.
func resolveFirestoreProject(ctx context.Context) (project, database string) {
	database = os.Getenv("FIRESTORE_DATABASE_ID")
	if database != "" && database != "(default)" && !transpiler.ValidFirestoreDatabaseID(database) {
		log.Printf("WARNING: FIRESTORE_DATABASE_ID %q is not a valid database ID — using (default)", database)
		database = ""
	}

	project = os.Getenv("FIRESTORE_PROJECT_ID")
	if project == "" && metadata.OnGCE() {
		p, err := metadata.ProjectIDWithContext(ctx)
		if err != nil {
			log.Printf("WARNING: detecting project from metadata server failed: %v", err)
		}
		project = p
	}
	switch {
	case project == "":
		log.Printf("WARNING: FIRESTORE_PROJECT_ID not set and project not detectable — firestore_app omitted, verify_api_key will return 503")
	case !transpiler.ValidFirestoreProjectID(project):
		log.Printf("WARNING: Firestore project %q is not a bare GCP project ID — firestore_app omitted, verify_api_key will return 503", project)
		project = ""
	}
	return project, database
}

// parseAllowedCallers splits a comma- or space-separated list of emails.
func parseAllowedCallers(raw string) map[string]bool {
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' })
	if len(fields) == 0 {
		return nil
	}
	allowed := make(map[string]bool, len(fields))
	for _, email := range fields {
		allowed[strings.ToLower(email)] = true
	}
	return allowed
}

func (s *deployServer) callerAllowed(email string) bool {
	return s.allowedCallers[strings.ToLower(email)]
}
