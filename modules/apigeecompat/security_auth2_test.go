package apigeecompat

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/go-jose/go-jose/v4"

	"caddygee/internal/securitytest"
)

// ─── Real Google ID token verification with a test key ───────────────────────

const auth2GoogleCertsURL = "https://www.googleapis.com/oauth2/v3/certs"

var (
	auth2IDKeyOnce sync.Once
	auth2IDKey     *rsa.PrivateKey
)

type auth2CertsTransport struct{ next http.RoundTripper }

func (c auth2CertsTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.String() != auth2GoogleCertsURL {
		return c.next.RoundTrip(r)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	body, _ := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kid": "auth2-test", "kty": "RSA", "alg": "RS256", "use": "sig",
		"n": b64(auth2IDKey.N.Bytes()), "e": b64(big.NewInt(int64(auth2IDKey.E)).Bytes()),
	}}})
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

// auth2UseTestGoogleKeys makes idtoken.Validate, which verify_google_idtoken
// calls, trust a key the test controls.
func auth2UseTestGoogleKeys(t *testing.T) {
	t.Helper()
	auth2IDKeyOnce.Do(func() {
		var err error
		if auth2IDKey, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
			panic(err)
		}
	})
	t.Setenv("CADDYGEE_BYPASS_IDTOKEN", "")
	orig := http.DefaultTransport
	http.DefaultTransport = auth2CertsTransport{next: orig}
	t.Cleanup(func() { http.DefaultTransport = orig })
}

// auth2GoogleToken mints a Google-style ID token signed by the test key. A nil
// claim value removes that claim.
func auth2GoogleToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	full := map[string]any{
		"iss": "https://accounts.google.com", "aud": "https://gateway.example.com", "sub": "1234567890",
		"email_verified": true, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
	for k, v := range claims {
		if v == nil {
			delete(full, k)
		} else {
			full[k] = v
		}
	}
	return authSign(t, jose.RS256, auth2IDKey, "auth2-test", full)
}

func auth2IDTokenPolicy(t *testing.T, allowed ...string) *VerifyGoogleIDToken {
	t.Helper()
	v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "https://gateway.example.com", AllowedEmails: allowed}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	return v
}

// --- AUTH-14 ---------------------------------------------------------------

func TestSecurity_AUTH14_DomainAllowlistRequiresHostedDomain(t *testing.T) {
	securitytest.Open(t, "AUTH-14")
	auth2UseTestGoogleKeys(t)
	v := auth2IDTokenPolicy(t, "*@example.com")

	managed := auth2GoogleToken(t, map[string]any{"email": "alice@example.com", "hd": "example.com"})
	if code, _, _ := authServe(v, authBearer(managed)); code != http.StatusOK {
		t.Fatalf("control: an account of the example.com organisation got %d", code)
	}
	consumer := auth2GoogleToken(t, map[string]any{"email": "mallory@example.com"})
	if code, nextRan, _ := authServe(v, authBearer(consumer)); nextRan {
		t.Errorf("*@example.com let in a Google account with an @example.com email but no hd claim (%d): any consumer account registered with an address at the domain, such as a former employee's, passes", code)
	}
	other := auth2GoogleToken(t, map[string]any{"email": "mallory@example.com", "hd": "elsewhere.example"})
	if _, nextRan, _ := authServe(v, authBearer(other)); nextRan {
		t.Error("*@example.com let in an account whose hosted domain is another organisation")
	}
}

func TestSecurity_AUTH14_UnverifiedEmailIsRejected(t *testing.T) {
	securitytest.Open(t, "AUTH-14")
	auth2UseTestGoogleKeys(t)
	v := auth2IDTokenPolicy(t, "caller@example.com")
	if code, _, _ := authServe(v, authBearer(auth2GoogleToken(t, map[string]any{"email": "caller@example.com"}))); code != http.StatusOK {
		t.Fatalf("control: a verified allowlisted email got %d", code)
	}
	for name, ev := range map[string]any{"false": false, "string \"false\"": "false"} {
		tok := auth2GoogleToken(t, map[string]any{"email": "caller@example.com", "email_verified": ev})
		if _, nextRan, _ := authServe(v, authBearer(tok)); nextRan {
			t.Errorf("email_verified=%s was accepted: an account that never proved it owns caller@example.com passes the allowlist", name)
		}
	}
	tok := auth2GoogleToken(t, map[string]any{"email": "caller@example.com", "email_verified": nil})
	if _, nextRan, _ := authServe(v, authBearer(tok)); nextRan {
		t.Error("a token with no email_verified claim was accepted")
	}
}

// --- AUTH-15 ---------------------------------------------------------------

func TestSecurity_AUTH15_JWKSFetchDoesNotFollowRedirects(t *testing.T) {
	securitytest.Open(t, "AUTH-15")
	k, _, _ := authKeys(t)
	body, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "a", Algorithm: "RS256", Use: "sig"}}})
	var internalHits atomic.Int64
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHits.Add(1)
		_, _ = w.Write(body)
	}))
	defer internal.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/computeMetadata/v1/", http.StatusFound)
	}))
	defer redirector.Close()

	v := &VerifyJWT{Algorithm: "RS256", JWKSURI: redirector.URL + "/jwks", PolicyName: "P", Issuer: authIss, Audience: authAud}
	if err := v.Provision(ZeroContext()); err != nil {
		t.Fatalf("Provision: %v", err)
	}
	code, _, _ := authServe(v, authBearer(authSign(t, jose.RS256, k, "a", authGoodClaims())))
	if internalHits.Load() > 0 {
		t.Errorf("the JWKS fetch followed a redirect to another address (%d requests reached it, request got %d): the deploy-time jwks_uri check is bypassed and the gateway makes requests the fragment policy forbids", internalHits.Load(), code)
	}
}

// --- AUTH-16 ---------------------------------------------------------------

// auth2Probe provisions a verify_api_key inside a real Caddy config, so the
// test can inspect the caches each instance gets.
type auth2Probe struct {
	BasePath string `json:"base_path"`
	inner    *VerifyAPIKey
}

var (
	auth2ProbesMu sync.Mutex
	auth2Probes   []*VerifyAPIKey
)

func init() { caddy.RegisterModule(auth2Probe{}) }

func (auth2Probe) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "http.handlers.auth2_vak_probe", New: func() caddy.Module { return new(auth2Probe) }}
}

func (p *auth2Probe) Provision(ctx caddy.Context) error {
	p.inner = &VerifyAPIKey{BasePath: p.BasePath}
	if err := p.inner.Provision(ctx); err != nil {
		return err
	}
	auth2ProbesMu.Lock()
	auth2Probes = append(auth2Probes, p.inner)
	auth2ProbesMu.Unlock()
	return nil
}

func (p *auth2Probe) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	return p.inner.ServeHTTP(w, r, next)
}

func TestSecurity_AUTH16_UnknownKeyCacheIsBoundedAcrossPolicies(t *testing.T) {
	securitytest.Open(t, "AUTH-16")
	if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
		t.Skip("FIRESTORE_EMULATOR_HOST not set")
	}
	const policies = 40
	var routes []any
	for i := 0; i < policies; i++ {
		routes = append(routes, map[string]any{
			"match":  []any{map[string]any{"path": []string{fmt.Sprintf("/p%d/*", i)}}},
			"handle": []any{map[string]any{"handler": "auth2_vak_probe", "base_path": fmt.Sprintf("/p%d", i)}},
		})
	}
	cfg, _ := json.Marshal(map[string]any{
		"admin": map[string]any{"disabled": true},
		"apps": map[string]any{
			"firestore": map[string]any{"project_id": "auth2-cache-test"},
			"http":      map[string]any{"servers": map[string]any{"s": map[string]any{"listen": []string{"127.0.0.1:0"}, "routes": routes}}},
		},
	})
	auth2ProbesMu.Lock()
	auth2Probes = nil
	auth2ProbesMu.Unlock()
	if err := caddy.Load(cfg, true); err != nil {
		t.Fatalf("loading config: %v", err)
	}
	t.Cleanup(func() { _ = caddy.Stop() })

	// An unauthenticated client sending random keys to each route fills each
	// policy's not-found budget. Set stands in for the Firestore miss.
	seen := map[*ttlCache[apiKeyDoc]]bool{}
	total := 0
	auth2ProbesMu.Lock()
	defer auth2ProbesMu.Unlock()
	for _, v := range auth2Probes {
		for j := 0; j < defaultCacheMaxNegative+100; j++ {
			b := make([]byte, 16)
			_, _ = rand.Read(b)
			v.keyCache.Set(hashKey(hex.EncodeToString(b)), nil)
		}
	}
	for _, v := range auth2Probes {
		if !seen[v.keyCache] {
			seen[v.keyCache] = true
			total += v.keyCache.Len()
		}
	}
	if limit := 2 * defaultCacheMaxNegative; total > limit {
		t.Errorf("%d verify_api_key policies hold %d unknown-key entries (~%d MiB) that any client can fill: the bound is per policy (%d each), so gateway memory grows with the number of policies tenants deploy", len(auth2Probes), total, total*213>>20, defaultCacheMaxNegative)
	}
}

// --- AUTH-18 ---------------------------------------------------------------

func TestSecurity_AUTH18_ProductQuotaWeekAndMonthAreNotSeconds(t *testing.T) {
	securitytest.Open(t, "AUTH-18")
	cases := []struct {
		unit string
		min  int64
	}{
		{"week", 7 * 86400},
		{"Week", 7 * 86400},
		{"month", 28 * 86400},
	}
	for _, c := range cases {
		if got := quotaIntervalSecs(1, c.unit); got < c.min {
			t.Errorf("a product quota of N per 1 %s sets apiproduct.developer.quota.interval to %d seconds, want at least %d: a quota reading it allows N per %d seconds instead of per %s", c.unit, got, c.min, got, c.unit)
		}
	}
}

// ─── Fuzz targets ────────────────────────────────────────────────────────────

// FuzzAUTH2EmailAllowlistAnchored: an email is allowed only if, lowercased, it
// equals an exact entry, or its domain is exactly a wildcard entry's domain and
// it has a non-empty local part.
func FuzzAUTH2EmailAllowlistAnchored(f *testing.F) {
	for _, s := range [][2]string{
		{"caller@example.com", "caller@example.com"},
		{"*@example.com", "a@example.com"},
		{"*@example.com", "a@sub.example.com"},
		{"*@example.com", "a@example.com.evil"},
		{"*@example.com", "@example.com"},
		{"*@example.com", "a@b@example.com"},
		{"Caller@Example.COM", "CALLER@example.com"},
		{"*@my-project.iam.gserviceaccount.com", "x@my-project.iam.gserviceaccount.com"},
		{"k@example.com", "K@example.com"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, entry, email string) {
		v := &VerifyGoogleIDToken{PolicyName: "P", Audience: "a", AllowedEmails: []string{entry}}
		if v.Provision(ZeroContext()) != nil {
			return
		}
		if !v.emailAllowed(email) {
			return
		}
		e := strings.ToLower(strings.TrimSpace(entry))
		got := strings.ToLower(email)
		if e == got {
			return
		}
		local, domain, ok := strings.Cut(got, "@")
		if strings.HasPrefix(e, "*@") && ok && local != "" && domain == e[2:] {
			return
		}
		t.Fatalf("allowlist %q let in %q, which neither equals the entry nor sits at exactly its domain", entry, email)
	})
}

// FuzzAUTH2AudienceBindingSameHost: when checkAudienceBinding accepts a
// target, the target is https and its host is the audience's host.
func FuzzAUTH2AudienceBindingSameHost(f *testing.F) {
	for _, s := range [][2]string{
		{"https://svc.example.com/x", "https://svc.example.com"},
		{"https://svc.example.com@evil.example/x", "https://svc.example.com"},
		{"https://evil.example/svc.example.com", "https://svc.example.com"},
		{"https://SVC.example.com:8443/", "https://svc.example.com"},
		{"http://svc.example.com/", "https://svc.example.com"},
		{"https://svc.example.com\\@evil.example/", "https://svc.example.com"},
		{"https://{flowvar.h}/x", "https://svc.example.com"},
	} {
		f.Add(s[0], s[1])
	}
	f.Setenv("CADDYGEE_BYPASS_IDTOKEN", "")
	f.Fuzz(func(t *testing.T, target, audience string) {
		if checkAudienceBinding(target, audience) != nil {
			return
		}
		tu, err := url.Parse(target)
		if err != nil || tu.Scheme != "https" {
			t.Fatalf("binding accepted %q for %q without https", target, audience)
		}
		au, _ := url.Parse(strings.TrimSpace(audience))
		if !strings.EqualFold(tu.Hostname(), au.Hostname()) || tu.Hostname() == "" {
			t.Fatalf("binding accepted target host %q for audience host %q", tu.Hostname(), au.Hostname())
		}
	})
}

// FuzzAUTH2TTLCacheBudgets: whatever sequence of sets and gets runs, the
// cache never holds more than its two budgets, a not-found entry never pushes
// out a found one, and the found entry just stored is always retrievable.
func FuzzAUTH2TTLCacheBudgets(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85})
	f.Add(bytes.Repeat([]byte{0x90, 0x10}, 40))
	f.Add([]byte("01297\xb9"))
	f.Fuzz(func(t *testing.T, ops []byte) {
		c := newTTLCache[string](time.Minute)
		c.maxEntries, c.maxNegative = 4, 3
		val := "v"
		for _, op := range ops {
			key := fmt.Sprint(op & 0x0f)
			switch {
			case op&0x80 != 0:
				before := c.found.Len()
				v, wasFound := c.Get(key)
				c.Set(key, nil)
				want := before
				if wasFound && v != nil {
					want--
				}
				if c.found.Len() != want {
					t.Fatalf("caching %q as not found changed the found entries from %d to %d", key, before, c.found.Len())
				}
			case op&0x40 != 0:
				c.Get(key)
			default:
				c.Set(key, &val)
				if v, ok := c.Get(key); !ok || v == nil {
					t.Fatalf("found entry %q is gone right after it was stored", key)
				}
			}
			if n := c.Len(); n > c.maxEntries+c.maxNegative || c.found.Len() > c.maxEntries || c.missing.Len() > c.maxNegative {
				t.Fatalf("cache holds %d entries (%d found, %d missing), budgets are %d+%d", n, c.found.Len(), c.missing.Len(), c.maxEntries, c.maxNegative)
			}
		}
	})
}

// FuzzAUTH2SingleBearer: a bearer token is returned only from a request with
// exactly one Authorization value, and never contains whitespace or a comma.
func FuzzAUTH2SingleBearer(f *testing.F) {
	f.Add("Bearer abc", "")
	f.Add("Bearer abc", "Bearer def")
	f.Add("Bearer a,b", "")
	f.Add("bearer abc", "")
	f.Add("Bearer  abc", "")
	f.Fuzz(func(t *testing.T, first, second string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header["Authorization"] = []string{first}
		if second != "" {
			r.Header["Authorization"] = append(r.Header["Authorization"], second)
		}
		tok, ok := singleBearer(r)
		if !ok {
			return
		}
		if len(r.Header.Values("Authorization")) != 1 {
			t.Fatalf("accepted %q from %d Authorization values", tok, len(r.Header.Values("Authorization")))
		}
		if tok == "" || strings.ContainsAny(tok, " \t,") || "Bearer "+tok != first {
			t.Fatalf("accepted token %q from %q", tok, first)
		}
	})
}
