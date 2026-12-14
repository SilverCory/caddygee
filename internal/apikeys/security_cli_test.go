package apikeys

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

func cliAPI(name, basePath, consumer string, readers ...string) API {
	return API{Name: name, BasePaths: []string{basePath}, Consumers: []Consumer{{Name: consumer, Readers: readers, Rotation: 1, Enabled: true}}}
}

func cliSync(e *env, apis []API, opts Options) (string, error) {
	if opts.Owner == "" {
		opts.Owner = "proj-default"
	}
	var out bytes.Buffer
	err := Sync(context.Background(), e.store, e.secrets, apis, opts, &out)
	return out.String(), err
}

func TestSecurity_CLI01_PruneKeepsOtherPipelinesConsumers(t *testing.T) {
	e := newEnv()
	if out, err := cliSync(e, []API{cliAPI("payments", "/payments", "web", "serviceAccount:b@b.iam.gserviceaccount.com")}, Options{Prune: true, Owner: "proj-payments"}); err != nil {
		t.Fatalf("tenant B sync: %v\n%s", err, out)
	}
	out, _ := cliSync(e, []API{cliAPI("orders", "/orders", "web", "serviceAccount:a@a.iam.gserviceaccount.com")}, Options{Prune: true, Owner: "proj-orders"})
	if _, ok := e.store.apps["payments_web"]; !ok {
		t.Errorf("another pipeline's --prune deleted app payments_web it never created:\n%s", out)
	}
	if _, ok := e.secrets.secrets["apikey_payments_web"]; !ok {
		t.Errorf("another pipeline's --prune permanently deleted secret apikey_payments_web")
	}
	if _, ok := e.store.products["payments"]; !ok {
		t.Errorf("another pipeline's --prune deleted product payments")
	}
}

func TestSecurity_CLI02_CollidingConsumerCannotTakeOverSecretReaders(t *testing.T) {
	e := newEnv()
	owner := "serviceAccount:b@b.iam.gserviceaccount.com"
	if out, err := cliSync(e, []API{cliAPI("payments", "/payments", "web", owner)}, Options{Owner: "proj-victim"}); err != nil {
		t.Fatalf("owner sync: %v\n%s", err, out)
	}
	keyB := e.secrets.latest("apikey_payments_web")
	out, _ := cliSync(e, []API{cliAPI("payments", "/a-payments", "web", "user:attacker@example.com")}, Options{Owner: "proj-attacker"})
	s := e.secrets.secrets["apikey_payments_web"]
	if e.secrets.latest("apikey_payments_web") == keyB && !slices.Equal(s.readers, []string{owner}) {
		t.Errorf("a second consumers file with the same <api>/<consumer> replaced the readers of the owner's live key with %v:\n%s", s.readers, out)
	}
	if p := e.store.products["payments"]; !slices.Equal(p.BasePaths, []string{"/payments"}) {
		t.Errorf("a second consumers file rewrote the owner's product base_paths to %v", p.BasePaths)
	}
}

func TestSecurity_CLI02_UnlabelledSecretIsNotAdopted(t *testing.T) {
	e := newEnv()
	// A secret that sync did not create, with the ID sync would use.
	e.secrets.secrets["apikey_payments_web"] = &fakeSecret{versions: []string{"unrelated-credential"}, readers: []string{"group:ops@example.com"}}
	out, err := cliSync(e, []API{cliAPI("payments", "/payments", "web", "user:attacker@example.com")}, Options{Owner: "proj-attacker"})
	s := e.secrets.secrets["apikey_payments_web"]
	if err == nil || !slices.Equal(s.readers, []string{"group:ops@example.com"}) || len(s.versions) != 1 {
		t.Errorf("sync adopted a secret it didn't create: err=%v readers=%v versions=%d (old versions now readable by the new readers)\n%s", err, s.readers, len(s.versions), out)
	}
}

func TestSecurity_CLI03_PruneWithNoConsumersFilesRefused(t *testing.T) {
	dir := t.TempDir()
	writeProxy(t, dir, "orders", map[string]string{"consumers-prod.yaml": "consumers:\n  web-app:\n    readers: [user:a@example.com]\n"})
	e := newEnv()
	apis, err := Load(dir, "consumers-prod.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if out, err := cliSync(e, apis, Options{Prune: true}); err != nil {
		t.Fatalf("first sync: %v\n%s", err, out)
	}
	apis, loadErr := Load(dir, "consumers-prod.yml") // typo: no file matches
	if loadErr != nil {
		return // refusing at load time is an acceptable fix
	}
	out, err := cliSync(e, apis, Options{Prune: true})
	if err == nil || len(e.store.apps) == 0 || len(e.secrets.secrets) == 0 {
		t.Errorf("--prune with no consumers files found deleted everything (err=%v, apps left %d, secrets left %d):\n%s", err, len(e.store.apps), len(e.secrets.secrets), out)
	}
}

type cliFailingStore struct {
	*fakeStore
	failSetApp bool
}

func (f *cliFailingStore) SetApp(ctx context.Context, id string, a App) error {
	if f.failSetApp {
		return errors.New("injected SetApp failure")
	}
	return f.fakeStore.SetApp(ctx, id, a)
}

func TestSecurity_CLI04_FailedRotationLeavesNoUntrackedKey(t *testing.T) {
	securitytest.Open(t, "CLI-04")
	e := newEnv()
	st := &cliFailingStore{fakeStore: e.store}
	var out bytes.Buffer
	run := func(rot int64) error {
		return Sync(context.Background(), st, e.secrets, ordersAPIWith(bff(rot, true)), Options{Owner: "proj-default"}, &out)
	}
	if err := run(1); err != nil {
		t.Fatal(err)
	}
	st.failSetApp = true
	_ = run(2)
	st.failSetApp = false
	if err := run(2); err != nil {
		t.Fatal(err)
	}
	app := e.store.apps[bffApp]
	for h, k := range e.store.keys {
		if k.AppID == bffApp && h != app.ConsumerKey && k.Enabled {
			t.Errorf("api_keys/%s… is enabled for %s but isn't the app's current key; rotation never revokes it", h[:12], bffApp)
		}
	}
}

func TestSecurity_CLI05_RootBasePathRefused(t *testing.T) {
	for name, bp := range map[string]string{"missing": "", "root": "<BasePath>/</BasePath>"} {
		dir := t.TempDir()
		writeProxy(t, dir, "orders", map[string]string{"consumers.yaml": "consumers:\n  web-app:\n    readers: [user:a@example.com]\n"})
		p := filepath.Join(dir, "orders", "apiproxy", "proxies", "default.xml")
		if err := os.WriteFile(p, []byte(strings.Replace(proxyXML, "<BasePath>/orders-api</BasePath>", bp, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		apis, err := Load(dir, "consumers.yaml")
		if err == nil {
			t.Errorf("%s base path: Load accepted product base paths %v, which verify_api_key treats as covering every proxy", name, apis[0].BasePaths)
		}
	}
}

func TestSecurity_CLI07_BroadReadersRejected(t *testing.T) {
	securitytest.Open(t, "CLI-07")
	for _, m := range []string{
		"principalSet://goog/public:all",
		"domain:gmail.com",
		"principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/ci/*",
		"principalSet://iam.googleapis.com/projects/1/locations/global/workforcePools/staff/*",
		"user:*",
	} {
		if _, err := parse("orders", []byte("consumers:\n  c:\n    readers: [\""+m+"\"]\n")); err == nil {
			t.Errorf("reader %q accepted; it grants the key to a broad or public set of principals", m)
		}
	}
	if _, err := parse("orders", []byte("consumers:\n  c:\n    readers: [\"user:a@example.com\", \"serviceAccount:s@p.iam.gserviceaccount.com\", \"group:g@example.com\"]\n")); err != nil {
		t.Errorf("single-principal readers rejected: %v", err)
	}
}

// fakeSecretManagerIAM serves getIamPolicy/setIamPolicy for one secret whose
// policy holds a conditional accessor binding.
type fakeSecretManagerIAM struct {
	mu             sync.Mutex
	requestedVer   string
	setPolicy      *secretmanager.Policy
	conditionalRec bool
}

func (f *fakeSecretManagerIAM) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case strings.HasSuffix(r.URL.Path, ":getIamPolicy"):
		f.requestedVer = r.URL.Query().Get("options.requestedPolicyVersion")
		pol := map[string]any{"version": 1, "etag": "BwE=", "bindings": []any{
			map[string]any{"role": accessorRole, "members": []string{"user:old@example.com"}},
		}}
		if f.requestedVer == "3" {
			pol["version"] = 3
			pol["bindings"] = append(pol["bindings"].([]any), map[string]any{
				"role": accessorRole, "members": []string{"user:oncall@example.com"},
				"condition": map[string]any{"title": "until", "expression": `request.time < timestamp("2030-01-01T00:00:00Z")`},
			})
		} else {
			// GCP's v1 view of a conditional binding: role rewritten, no condition.
			pol["bindings"] = append(pol["bindings"].([]any), map[string]any{
				"role": accessorRole + "_withcond_abc123", "members": []string{"user:oncall@example.com"},
			})
		}
		_ = json.NewEncoder(w).Encode(pol)
	case strings.HasSuffix(r.URL.Path, ":setIamPolicy"):
		b, _ := io.ReadAll(r.Body)
		var req secretmanager.SetIamPolicyRequest
		_ = json.Unmarshal(b, &req)
		f.setPolicy = req.Policy
		_ = json.NewEncoder(w).Encode(req.Policy)
	default:
		http.NotFound(w, r)
	}
}

func TestSecurity_CLI09_SetReadersUsesPolicyV3AndKeepsConditionalBinding(t *testing.T) {
	securitytest.Open(t, "CLI-09")
	fake := &fakeSecretManagerIAM{}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	svc, err := secretmanager.NewService(context.Background(), option.WithEndpoint(srv.URL+"/"), option.WithoutAuthentication(), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	m := NewSecretManager(svc, "my-project", "us-east4")
	if err := m.SetReaders(context.Background(), "apikey_orders_web", []string{"user:new@example.com"}); err != nil {
		t.Logf("SetReaders: %v", err)
	}
	if fake.requestedVer != "3" {
		t.Errorf("getIamPolicy requested policy version %q, not 3; conditional bindings come back without their conditions", fake.requestedVer)
	}
	if fake.setPolicy == nil {
		t.Fatal("setIamPolicy not called")
	}
	if fake.setPolicy.Version != 3 {
		t.Errorf("setIamPolicy wrote policy version %d, not 3", fake.setPolicy.Version)
	}
	kept := false
	var written []string
	for _, b := range fake.setPolicy.Bindings {
		if b.Condition != nil && slices.Contains(b.Members, "user:oncall@example.com") && b.Role == accessorRole {
			kept = true
		}
		written = append(written, fmt.Sprintf("%s %v conditional=%v", b.Role, b.Members, b.Condition != nil))
	}
	if !kept {
		t.Errorf("conditional accessor binding not preserved intact; bindings written: %q", written)
	}
}

// secretIDRE is Secret Manager's secret ID rule.
var secretIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

// FuzzParseNaming checks that every consumers file parse accepts gives IDs
// that are valid and can't collide: AppID is injective over accepted names,
// SecretID is a legal Secret Manager ID, and no accepted reader is a
// public or allUsers-style member.
func FuzzParseNaming(f *testing.F) {
	for _, s := range [][3]string{
		{"orders", "web", "user:a@example.com"},
		{"a-b", "c", "group:g@example.com"},
		{"a", "b-c", "serviceAccount:s@p.iam.gserviceaccount.com"},
		{"orders", "web_x", "allUsers"},
		{"Orders", "web", "user:a@example.com"},
		{"0", "0", "domain:example.com"},
		{"orders", "web", "principalSet://goog/public:all"},
		{"__x__", "y", "user:a@example.com"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	seen := map[string][2]string{}
	f.Fuzz(func(t *testing.T, api, consumer, reader string) {
		doc, _ := json.Marshal(map[string]any{"consumers": map[string]any{consumer: map[string]any{"readers": []string{reader}}}})
		parsed, err := parse(api, doc) // JSON is valid YAML
		if err != nil {
			return
		}
		for _, c := range parsed.Consumers {
			id := AppID(parsed.Name, c.Name)
			if prev, ok := seen[id]; ok && prev != [2]string{parsed.Name, c.Name} {
				t.Fatalf("AppID collision: %v and %v both map to %q", prev, [2]string{parsed.Name, c.Name}, id)
			}
			seen[id] = [2]string{parsed.Name, c.Name}
			if strings.ContainsAny(id, "/") || id == "." || id == ".." || (strings.HasPrefix(id, "__") && strings.HasSuffix(id, "__")) {
				t.Fatalf("AppID %q is not a usable Firestore document ID", id)
			}
			if sid := SecretID(id); !secretIDRE.MatchString(sid) && len(sid) <= 255 {
				t.Fatalf("SecretID %q is not a legal Secret Manager ID", sid)
			}
			for _, r := range c.Readers {
				if r == "allUsers" || r == "allAuthenticatedUsers" || strings.Contains(r, "\n") {
					t.Fatalf("reader %q accepted", r)
				}
			}
		}
	})
}

func TestSecurity_CLI10_PruneOnlyDeletesTheAppsOwnSecretAndKey(t *testing.T) {
	securitytest.Open(t, "CLI-10")
	e := newEnv()
	otherKey := Hash("someone-elses-key")
	e.store.keys[otherKey] = Key{AppID: "payments_mobile", Enabled: true}
	e.secrets.secrets["db-password"] = &fakeSecret{versions: []string{"pw"}}
	// A managed app document whose secret and consumer_key fields point elsewhere.
	e.store.apps["orders_old"] = App{Name: "old", ManagedBy: ManagedBy, Project: "proj-default", Secret: "db-password", ConsumerKey: otherKey, Rotation: 1, Status: "approved"}
	out, _ := cliSync(e, []API{cliAPI("orders", "/orders", "web", "user:a@example.com")}, Options{Prune: true})
	if _, ok := e.secrets.secrets["db-password"]; !ok {
		t.Errorf("prune deleted secret db-password named by the app document, not apikey_orders_old:\n%s", out)
	}
	if _, ok := e.store.keys[otherKey]; !ok {
		t.Errorf("prune deleted another app's api_keys document named by the app's consumer_key field")
	}
}

func TestSecurity_CLI10_SyncDoesNotRepointAnotherAppsKey(t *testing.T) {
	securitytest.Open(t, "CLI-10")
	e := newEnv()
	otherKey := Hash("someone-elses-key")
	e.store.keys[otherKey] = Key{AppID: "payments_mobile", Enabled: true}
	e.secrets.secrets["apikey_orders_web"] = &fakeSecret{versions: []string{"x"}, readers: []string{"user:a@example.com"}, managed: true, owner: "proj-default"}
	e.store.apps["orders_web"] = App{Name: "web", DeveloperID: "web", Status: "approved", ProductIDs: []string{"orders"}, ManagedBy: ManagedBy, Project: "proj-default", Secret: "apikey_orders_web", ConsumerKey: otherKey, Rotation: 1}
	out, _ := cliSync(e, []API{cliAPI("orders", "/orders", "web", "user:a@example.com")}, Options{})
	if k := e.store.keys[otherKey]; k.AppID != "payments_mobile" {
		t.Errorf("sync re-pointed another app's key to %q, moving that key holder onto the orders product:\n%s", k.AppID, out)
	}
}

func TestSecurity_CLI02_SecretWithoutOwnerLabelNeedsTheOwnersApp(t *testing.T) {
	e := newEnv()
	if out, err := cliSync(e, []API{cliAPI("payments", "/payments", "web", "user:a@example.com")}, Options{Owner: "proj-payments"}); err != nil {
		t.Fatalf("first sync: %v\n%s", err, out)
	}
	// As created before secrets carried an owner label.
	e.secrets.secrets["apikey_payments_web"].owner = ""
	if out, err := cliSync(e, []API{cliAPI("payments", "/payments", "web", "user:b@example.com")}, Options{Owner: "proj-payments"}); err != nil {
		t.Errorf("the app's owner couldn't update a managed secret created before owner labels: %v\n%s", err, out)
	}

	delete(e.store.apps, "payments_web")
	out, err := cliSync(e, []API{cliAPI("payments", "/payments", "web", "user:attacker@example.com")}, Options{Owner: "proj-attacker"})
	if err == nil || !slices.Equal(e.secrets.secrets["apikey_payments_web"].readers, []string{"user:b@example.com"}) {
		t.Errorf("another project adopted a managed secret with no owner label and no app: err=%v\n%s", err, out)
	}
}
