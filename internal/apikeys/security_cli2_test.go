package apikeys

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"

	"caddygee/internal/securitytest"
)

func cli2Sync(e *env, apis []API, owner string, prune bool) (string, error) {
	var out bytes.Buffer
	err := Sync(context.Background(), e.store, e.secrets, apis, Options{Owner: owner, Prune: prune}, &out)
	return out.String(), err
}

// --owner-project is whatever the caller passes. A party that can run sync
// against the shared project mints a key, readable only by itself, that the
// gateway accepts on another project's routes. Nothing in the CLI can verify
// the owner, so the minimum fix is that the docs stop presenting owner
// scoping as a boundary and say sync must run from one trusted pipeline.
func TestSecurity_CLI11_DocsDoNotClaimOwnerScopingIsABoundary(t *testing.T) {
	securitytest.Open(t, "CLI-11")

	// The attack itself, so the test documents what the docs must warn about.
	e := newEnv()
	if out, err := cli2Sync(e, []API{cliAPI("payments", "/payments", "web", "serviceAccount:victim@victim.iam.gserviceaccount.com")}, "proj-victim", false); err != nil {
		t.Fatalf("victim sync: %v\n%s", err, out)
	}
	out, err := cli2Sync(e, []API{cliAPI("payments", "/payments", "backdoor", "user:attacker@example.com")}, "proj-victim", false)
	if err != nil {
		t.Fatalf("attacker sync with --owner-project proj-victim: %v\n%s", err, out)
	}
	app := e.store.apps["payments_backdoor"]
	if app.Project != "proj-victim" || e.store.products["payments"].Project != "proj-victim" {
		t.Fatalf("attack setup didn't produce a victim-owned app: %+v", app)
	}

	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "api-keys.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	warn := regexp.MustCompile(`(?is)owner-project[^.]{0,200}\b(not verified|isn't verified|is not verified|not checked|isn't checked|not authenticated|self-declared|self-asserted)`)
	if !warn.MatchString(doc) {
		t.Errorf("docs/api-keys.md presents --owner-project as isolation (\"caddygee only accepts a key on routes deployed by its owner\") without saying the CLI can't verify it: "+
			"a sync run with --owner-project proj-victim just minted app %s, readable only by user:attacker@example.com, on proj-victim's product", "payments_backdoor")
	}
	if !regexp.MustCompile(`(?is)(one|single|central)[^.]{0,80}trusted[^.]{0,40}pipeline`).MatchString(doc) {
		t.Errorf("docs/api-keys.md doesn't say consumers sync must run from one trusted pipeline per environment, although any identity that can run it can act as any owner")
	}
}

// Removing a reader leaves them a working key: they read it while they were a
// reader, and sync only changes the IAM binding.
func TestSecurity_CLI12_RemovingAReaderReplacesTheKey(t *testing.T) {
	securitytest.Open(t, "CLI-12")
	e := newEnv()
	alice, mallory := "user:alice@example.com", "user:mallory@example.com"
	if out, err := cli2Sync(e, []API{cliAPI("orders", "/orders", "web", alice, mallory)}, "proj-orders", false); err != nil {
		t.Fatalf("first sync: %v\n%s", err, out)
	}
	oldHash := e.store.apps["orders_web"].ConsumerKey
	out, err := cli2Sync(e, []API{cliAPI("orders", "/orders", "web", alice)}, "proj-orders", false)
	readers := e.secrets.secrets["apikey_orders_web"].readers
	if err != nil && slices.Contains(readers, mallory) {
		return // refusing to drop a reader without a rotation is an acceptable fix
	}
	if k, ok := e.store.keys[oldHash]; ok && k.Enabled {
		t.Errorf("reader %s was removed from apikey_orders_web but the key they read is still enabled (api_keys/%s…); "+
			"removing a reader must mint a new key or be refused until rotation is raised:\n%s", mallory, oldHash[:12], out)
	}
}

// fakeSM is a minimal Secret Manager REST API for one project: secrets with
// labels, IAM policies and versions.
type fakeSM struct {
	mu       sync.Mutex
	labels   map[string]map[string]string
	policies map[string]*secretmanager.Policy
	versions map[string][]string
}

func newFakeSM() *fakeSM {
	return &fakeSM{labels: map[string]map[string]string{}, policies: map[string]*secretmanager.Policy{}, versions: map[string][]string{}}
}

func (f *fakeSM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	path := strings.TrimPrefix(r.URL.Path, "/v1/")
	id := path[strings.LastIndex(path, "/")+1:]
	if i := strings.Index(id, ":"); i >= 0 {
		id = id[:i]
	}
	body, _ := io.ReadAll(r.Body)
	switch {
	case strings.HasSuffix(path, ":getIamPolicy"):
		p := f.policies[id]
		if p == nil {
			p = &secretmanager.Policy{Etag: "BwE="}
		}
		_ = json.NewEncoder(w).Encode(p)
	case strings.HasSuffix(path, ":setIamPolicy"):
		var req secretmanager.SetIamPolicyRequest
		_ = json.Unmarshal(body, &req)
		f.policies[id] = req.Policy
		_ = json.NewEncoder(w).Encode(req.Policy)
	case strings.HasSuffix(path, ":addVersion"):
		var req secretmanager.AddSecretVersionRequest
		_ = json.Unmarshal(body, &req)
		f.versions[id] = append(f.versions[id], req.Payload.Data)
		_ = json.NewEncoder(w).Encode(map[string]string{"name": path})
	case r.Method == http.MethodPost && strings.HasSuffix(path, "/secrets"):
		sid := r.URL.Query().Get("secretId")
		var s secretmanager.Secret
		_ = json.Unmarshal(body, &s)
		f.labels[sid] = s.Labels
		_ = json.NewEncoder(w).Encode(s)
	case r.Method == http.MethodGet:
		l, ok := f.labels[id]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":{"code":404,"message":"not found"}}`))
			return
		}
		_ = json.NewEncoder(w).Encode(secretmanager.Secret{Labels: l})
	default:
		http.NotFound(w, r)
	}
}

// grantsVersionAccess reports whether role lets its members read versions.
func grantsVersionAccess(role string) bool {
	switch role {
	case accessorRole, "roles/secretmanager.admin", "roles/owner":
		return true
	}
	return false
}

// A managed, owner-labelled secret that sync adopts for a new consumer keeps
// every binding except the unconditional secretAccessor one. A
// roles/secretmanager.admin binding planted by anyone with setIamPolicy on
// apikey_* secrets (every sync identity) reads the key sync adds.
func TestSecurity_CLI13_AdoptedSecretKeepsNoOtherReader(t *testing.T) {
	securitytest.Open(t, "CLI-13")
	fake := newFakeSM()
	fake.labels["apikey_orders_web"] = map[string]string{managedByLabel: managedByValue, ownerLabel: "proj-orders"}
	fake.policies["apikey_orders_web"] = &secretmanager.Policy{Etag: "BwE=", Bindings: []*secretmanager.Binding{
		{Role: "roles/secretmanager.admin", Members: []string{"user:attacker@example.com"}},
	}}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	svc, err := secretmanager.NewService(context.Background(), option.WithEndpoint(srv.URL+"/"), option.WithoutAuthentication(), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	err = Sync(context.Background(), newFakeStore(), NewSecretManager(svc, "gw-project", "us-east4"),
		[]API{cliAPI("orders", "/orders", "web", "serviceAccount:web@orders.iam.gserviceaccount.com")},
		Options{Owner: "proj-orders"}, &out)

	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.versions["apikey_orders_web"]) == 0 {
		if err == nil {
			t.Fatalf("sync neither added a key nor failed:\n%s", out.String())
		}
		return // refusing to adopt a secret with foreign bindings is an acceptable fix
	}
	for _, b := range fake.policies["apikey_orders_web"].Bindings {
		if grantsVersionAccess(b.Role) && slices.Contains(b.Members, "user:attacker@example.com") {
			t.Errorf("sync added a key to apikey_orders_web while %s %v can still read it; sync reported only:\n%s", b.Role, b.Members, out.String())
		}
	}
}

// Sync takes over a product with no project, whoever runs it. A legacy
// (pre-owner) product is claimed by the first project to name it, and
// migrate then gives that project the product's legacy apps.
func TestSecurity_CLI14_ProjectlessProductNotClaimedBySync(t *testing.T) {
	securitytest.Open(t, "CLI-14")
	e := newEnv()
	e.store.products["payments"] = Product{Name: "payments", BasePaths: []string{"/payments"}, ManagedBy: ManagedBy}
	e.store.apps["payments_web"] = App{Name: "web", Status: "approved", ProductIDs: []string{"payments"}, ManagedBy: ManagedBy}
	out, _ := cli2Sync(e, []API{cliAPI("payments", "/a-payments", "x", "user:attacker@example.com")}, "proj-attacker", false)
	if p := e.store.products["payments"]; p.Project != "" {
		t.Errorf("sync for proj-attacker claimed project-less product payments (now project=%q, base_paths %v); "+
			"migrate would then assign its legacy app payments_web to proj-attacker:\n%s", p.Project, p.BasePaths, out)
	}
}

// A proxy folder that is a symlink is skipped without a word, so --prune
// deletes its apps, keys and secrets.
func TestSecurity_CLI15_SymlinkedProxyFolderNotSilentlySkipped(t *testing.T) {
	securitytest.Open(t, "CLI-15")
	root := t.TempDir()
	dir := filepath.Join(root, "proxies")
	writeProxy(t, dir, "orders", map[string]string{"consumers.yaml": "consumers:\n  web:\n    readers: [user:a@example.com]\n"})
	writeProxy(t, filepath.Join(root, "shared"), "payments", map[string]string{"consumers.yaml": "consumers:\n  web:\n    readers: [user:b@example.com]\n"})
	if err := os.Symlink(filepath.Join(root, "shared", "payments"), filepath.Join(dir, "payments")); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	apis, err := Load(dir, "consumers.yaml")
	if err != nil {
		return // refusing the symlinked folder is an acceptable fix
	}
	for _, a := range apis {
		if a.Name == "payments" {
			return
		}
	}
	e := newEnv()
	_, _ = cli2Sync(e, []API{cliAPI("payments", "/payments", "web", "user:b@example.com")}, "proj-x", false)
	out, _ := cli2Sync(e, apis, "proj-x", true)
	t.Errorf("Load skipped the symlinked proxy folder payments without an error; --prune then removed its consumers:\n%s", out)
}

// Only the first YAML document is read and an explicit null enabled means
// enabled, so a revocation written either way is ignored. Control and
// format characters in readers are accepted and echoed raw to CI logs.
func TestSecurity_CLI18_AmbiguousConsumersFileRejected(t *testing.T) {
	securitytest.Open(t, "CLI-18")
	for name, y := range map[string]string{
		"second document revokes": "consumers:\n  web:\n    readers: [user:a@example.com]\n---\nconsumers:\n  web:\n    readers: [user:a@example.com]\n    enabled: false\n",
		"enabled: null":           "consumers:\n  web:\n    readers: [user:a@example.com]\n    enabled: null\n",
		"enabled: (empty)":        "consumers:\n  web:\n    readers: [user:a@example.com]\n    enabled:\n",
		"ESC in reader":           "consumers:\n  web:\n    readers: [\"user:a\\e[2Kok@example.com\"]\n",
		"bidi override in reader": "consumers:\n  web:\n    readers: [\"user:moc.elpmaxe@‮a\"]\n",
	} {
		api, err := parse("orders", []byte(y))
		if err != nil {
			continue
		}
		if len(api.Consumers) == 1 && !api.Consumers[0].Enabled && !strings.Contains(name, "reader") {
			continue
		}
		t.Errorf("%s: accepted as %+v; the file's author or reviewer can't tell what sync will do", name, api.Consumers)
	}
}

// When the product belongs to another project, sync reports it and then
// creates the consumers' apps, keys and secrets under that product anyway.
// They never work, but they take the <api>_<consumer> app and secret names
// from the product's owner, whose own sync of that consumer then fails.
func TestSecurity_CLI19_NoAppsUnderARefusedProduct(t *testing.T) {
	securitytest.Open(t, "CLI-19")
	e := newEnv()
	if out, err := cli2Sync(e, []API{cliAPI("payments", "/payments", "web", "user:a@example.com")}, "proj-payments", false); err != nil {
		t.Fatalf("owner sync: %v\n%s", err, out)
	}
	out, err := cli2Sync(e, []API{cliAPI("payments", "/payments", "partner", "user:attacker@example.com")}, "proj-other", false)
	if err == nil {
		t.Fatalf("sync of another project's product succeeded:\n%s", out)
	}
	if _, ok := e.store.apps["payments_partner"]; ok {
		t.Errorf("sync refused product payments (owned by proj-payments) but still created app payments_partner and secret %s for proj-other:\n%s", SecretID("payments_partner"), out)
	}
	if out, err := cli2Sync(e, []API{{Name: "payments", BasePaths: []string{"/payments"}, Consumers: []Consumer{
		{Name: "web", Readers: []string{"user:a@example.com"}, Rotation: 1, Enabled: true},
		{Name: "partner", Readers: []string{"user:p@example.com"}, Rotation: 1, Enabled: true},
	}}}, "proj-payments", false); err != nil {
		t.Errorf("the product's owner can no longer add consumer partner: %v\n%s", err, out)
	}
}

// FuzzSyncOwnerIsolation runs two owners' syncs in a fuzzed order over shared
// fakes. Whatever the order, prune flags and colliding names, a sync for one
// owner never changes or removes the other owner's products, apps, keys,
// secret readers or secret versions.
func FuzzSyncOwnerIsolation(f *testing.F) {
	f.Add("orders", "web", "orders", "web", uint8(0b1011))
	f.Add("orders", "web", "payments", "web", uint8(0b0110))
	f.Add("a", "b", "a", "c", uint8(0xff))
	f.Add("orders", "web", "orders", "mobile", uint8(0b0001))
	f.Fuzz(func(t *testing.T, apiA, consA, apiB, consB string, flags uint8) {
		for _, n := range []string{apiA, consA, apiB, consB} {
			if !nameRE.MatchString(n) || len(n) > 30 {
				return
			}
		}
		e := newEnv()
		a := []API{cliAPI(apiA, "/"+apiA, consA, "user:a@example.com")}
		a[0].Consumers[0].Rotation = int64(flags&3) + 1
		if _, err := cli2Sync(e, a, "proj-a", flags&4 != 0); err != nil {
			t.Fatalf("owner A's first sync failed: %v", err)
		}
		type snap struct {
			products map[string]Product
			apps     map[string]App
			keys     map[string]Key
			secrets  map[string]string
		}
		take := func() snap {
			s := snap{products: map[string]Product{}, apps: map[string]App{}, keys: map[string]Key{}, secrets: map[string]string{}}
			for id, p := range e.store.products {
				if p.Project == "proj-a" {
					s.products[id] = p
				}
			}
			for id, ap := range e.store.apps {
				if ap.Project == "proj-a" {
					s.apps[id] = ap
					if k, ok := e.store.keys[ap.ConsumerKey]; ok {
						s.keys[ap.ConsumerKey] = k
					}
				}
			}
			for id, sec := range e.secrets.secrets {
				if sec.owner == "proj-a" {
					s.secrets[id] = fmt.Sprint(sec.readers, sec.versions)
				}
			}
			return s
		}
		before := take()
		b := []API{cliAPI(apiB, "/"+apiB, consB, "user:b@example.com")}
		if flags&8 != 0 {
			b = append(b, cliAPI(apiA, "/x-"+apiA, consA, "user:b@example.com"))
		}
		_, _ = cli2Sync(e, b, "proj-b", flags&16 != 0 || flags&8 != 0)
		after := take()
		if fmt.Sprint(before) != fmt.Sprint(after) {
			t.Fatalf("owner B's sync changed owner A's data:\nbefore %+v\nafter  %+v", before, after)
		}
	})
}

// FuzzConsumersFileReaders parses arbitrary consumers files. Every accepted
// consumer has a valid name, at least one reader, sorted unique readers, and
// readers that are a known member type and never allUsers-style, and a
// rotation of at least 1.
func FuzzConsumersFileReaders(f *testing.F) {
	for _, s := range []string{
		"consumers:\n  web:\n    readers: [user:a@example.com]\n",
		"consumers:\n  web:\n    readers: [user:a@example.com, user:a@example.com]\n    enabled: false\n",
		"consumers:\n  web: &x\n    readers: [group:g@example.com]\n  app:\n    <<: *x\n",
		"product:\n  quota: 5/minute\nconsumers: {}\n",
		"consumers:\n  web:\n    readers: [\"allUsers\"]\n",
		"consumers:\n  Web:\n    readers: [user:a@example.com]\n",
		"consumers:\n  web:\n    readers: []\n",
		"consumers:\n  web:\n    readers: [user:a@example.com]\n    enabled: off\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		api, err := parse("orders", b)
		if err != nil {
			return
		}
		for _, c := range api.Consumers {
			if !nameRE.MatchString(c.Name) {
				t.Fatalf("accepted consumer name %q", c.Name)
			}
			if len(c.Readers) == 0 || !slices.IsSorted(c.Readers) || len(slices.Compact(slices.Clone(c.Readers))) != len(c.Readers) {
				t.Fatalf("consumer %s readers %q are empty, unsorted or repeated", c.Name, c.Readers)
			}
			for _, r := range c.Readers {
				if !memberRE.MatchString(r) || r == "allUsers" || r == "allAuthenticatedUsers" {
					t.Fatalf("consumer %s accepted reader %q", c.Name, r)
				}
			}
			if c.Rotation < 1 {
				t.Fatalf("consumer %s rotation %d", c.Name, c.Rotation)
			}
		}
		if api.QuotaLimit < 0 || (api.QuotaLimit > 0 && api.QuotaInterval != 1) {
			t.Fatalf("quota %d/%d %s", api.QuotaLimit, api.QuotaInterval, api.QuotaTimeUnit)
		}
	})
}
