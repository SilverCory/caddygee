package apikeys

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"caddygee/modules/apigeecompat"
)

type fakeStore struct {
	products map[string]Product
	apps     map[string]App
	keys     map[string]Key
}

func newFakeStore() *fakeStore {
	return &fakeStore{products: map[string]Product{}, apps: map[string]App{}, keys: map[string]Key{}}
}

func ptr[T any](m map[string]T, id string) *T {
	if v, ok := m[id]; ok {
		return &v
	}
	return nil
}

func managedOnly[T any](m map[string]T, by func(T) string) map[string]T {
	out := map[string]T{}
	for k, v := range m {
		if by(v) == ManagedBy {
			out[k] = v
		}
	}
	return out
}

func (f *fakeStore) GetProduct(_ context.Context, id string) (*Product, error) {
	return ptr(f.products, id), nil
}
func (f *fakeStore) SetProduct(_ context.Context, id string, p Product) error {
	f.products[id] = p
	return nil
}
func (f *fakeStore) DeleteProduct(_ context.Context, id string) error {
	delete(f.products, id)
	return nil
}
func (f *fakeStore) ManagedProducts(context.Context) (map[string]Product, error) {
	return managedOnly(f.products, func(p Product) string { return p.ManagedBy }), nil
}
func (f *fakeStore) GetApp(_ context.Context, id string) (*App, error) { return ptr(f.apps, id), nil }
func (f *fakeStore) SetApp(_ context.Context, id string, a App) error {
	f.apps[id] = a
	return nil
}
func (f *fakeStore) DeleteApp(_ context.Context, id string) error {
	delete(f.apps, id)
	return nil
}
func (f *fakeStore) ManagedApps(context.Context) (map[string]App, error) {
	return managedOnly(f.apps, func(a App) string { return a.ManagedBy }), nil
}
func (f *fakeStore) GetKey(_ context.Context, h string) (*Key, error) { return ptr(f.keys, h), nil }
func (f *fakeStore) SetKey(_ context.Context, h string, k Key) error {
	f.keys[h] = k
	return nil
}
func (f *fakeStore) DeleteKey(_ context.Context, h string) error {
	delete(f.keys, h)
	return nil
}

type fakeSecret struct {
	versions []string
	readers  []string
	managed  bool
	owner    string
}

type fakeSecrets struct {
	secrets map[string]*fakeSecret
	failAdd bool
}

func (f *fakeSecrets) Lookup(_ context.Context, id string) (*SecretInfo, error) {
	s, ok := f.secrets[id]
	if !ok {
		return nil, nil
	}
	return &SecretInfo{Managed: s.managed, Owner: s.owner}, nil
}
func (f *fakeSecrets) Create(_ context.Context, id, owner string) error {
	if _, ok := f.secrets[id]; ok {
		return fmt.Errorf("%s exists", id)
	}
	f.secrets[id] = &fakeSecret{managed: true, owner: owner}
	return nil
}
func (f *fakeSecrets) AddVersion(_ context.Context, id string, payload []byte) error {
	if f.failAdd {
		return fmt.Errorf("add failed")
	}
	f.secrets[id].versions = append(f.secrets[id].versions, string(payload))
	return nil
}
func (f *fakeSecrets) Readers(_ context.Context, id string) ([]string, error) {
	return f.secrets[id].readers, nil
}
func (f *fakeSecrets) SetReaders(_ context.Context, id string, m []string) error {
	f.secrets[id].readers = m
	return nil
}
func (f *fakeSecrets) Delete(_ context.Context, id string) error {
	delete(f.secrets, id)
	return nil
}

func (f *fakeSecrets) latest(id string) string {
	v := f.secrets[id].versions
	return v[len(v)-1]
}

type env struct {
	store   *fakeStore
	secrets *fakeSecrets
}

func newEnv() *env {
	return &env{store: newFakeStore(), secrets: &fakeSecrets{secrets: map[string]*fakeSecret{}}}
}

func (e *env) sync(t *testing.T, apis []API, opts Options) string {
	t.Helper()
	if opts.Owner == "" {
		opts.Owner = testOwner
	}
	var out bytes.Buffer
	if err := Sync(context.Background(), e.store, e.secrets, apis, opts, &out); err != nil {
		t.Fatalf("Sync: %v\n%s", err, out.String())
	}
	return out.String()
}

func ordersAPIWith(consumers ...Consumer) []API {
	return []API{{Name: "orders-api", BasePaths: []string{"/orders-api"}, Consumers: consumers}}
}

func bff(rotation int64, enabled bool, readers ...string) Consumer {
	if len(readers) == 0 {
		readers = []string{"serviceAccount:bff@p.iam.gserviceaccount.com"}
	}
	return Consumer{Name: "bff", Readers: readers, Rotation: rotation, Enabled: enabled}
}

const bffApp, bffSecret = "orders-api_bff", "apikey_orders-api_bff"

func TestSyncCreatesProductAppKeyAndSecret(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPIWith(bff(1, true)), Options{})

	if p := e.store.products["orders-api"]; !slices.Equal(p.BasePaths, []string{"/orders-api"}) || p.ManagedBy != ManagedBy {
		t.Errorf("product = %+v", p)
	}
	app := e.store.apps[bffApp]
	if app.Status != "approved" || !slices.Equal(app.ProductIDs, []string{"orders-api"}) || app.Secret != bffSecret {
		t.Errorf("app = %+v", app)
	}
	raw := e.secrets.latest(bffSecret)
	if app.ConsumerKey != Hash(raw) {
		t.Errorf("app consumer_key %s is not the hash of the stored key", app.ConsumerKey)
	}
	if k := e.store.keys[Hash(raw)]; k.AppID != bffApp || !k.Enabled {
		t.Errorf("key = %+v", k)
	}
	if got := e.secrets.secrets[bffSecret].readers; !slices.Equal(got, []string{"serviceAccount:bff@p.iam.gserviceaccount.com"}) {
		t.Errorf("readers = %v", got)
	}
}

func TestSyncIsIdempotent(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPIWith(bff(1, true)), Options{})
	if out := e.sync(t, ordersAPIWith(bff(1, true)), Options{}); out != "" {
		t.Errorf("second sync reported changes:\n%s", out)
	}
	if n := len(e.secrets.secrets[bffSecret].versions); n != 1 {
		t.Errorf("secret has %d versions, want 1", n)
	}
}

func TestSyncRotationReplacesKey(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPIWith(bff(1, true)), Options{})
	old := Hash(e.secrets.latest(bffSecret))
	e.sync(t, ordersAPIWith(bff(2, true)), Options{})
	newHash := Hash(e.secrets.latest(bffSecret))

	if old == newHash {
		t.Fatal("rotation kept the same key")
	}
	if _, ok := e.store.keys[old]; ok {
		t.Error("old key still in api_keys")
	}
	if e.store.apps[bffApp].ConsumerKey != newHash || !e.store.keys[newHash].Enabled {
		t.Errorf("app = %+v, key = %+v", e.store.apps[bffApp], e.store.keys[newHash])
	}
}

func TestSyncDisableKeepsSecret(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPIWith(bff(1, true)), Options{})
	hash := e.store.apps[bffApp].ConsumerKey
	e.sync(t, ordersAPIWith(bff(1, false)), Options{})

	if e.store.keys[hash].Enabled || e.store.apps[bffApp].Status != "revoked" {
		t.Errorf("key = %+v, app status %s", e.store.keys[hash], e.store.apps[bffApp].Status)
	}
	if _, ok := e.secrets.secrets[bffSecret]; !ok {
		t.Error("secret removed")
	}
	e.sync(t, ordersAPIWith(bff(1, true)), Options{})
	if !e.store.keys[hash].Enabled || e.store.apps[bffApp].ConsumerKey != hash {
		t.Error("re-enabling didn't restore the same key")
	}
}

func TestSyncUpdatesReaders(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPIWith(bff(1, true)), Options{})
	e.sync(t, ordersAPIWith(bff(1, true, "group:team@example.com")), Options{})
	if got := e.secrets.secrets[bffSecret].readers; !slices.Equal(got, []string{"group:team@example.com"}) {
		t.Errorf("readers = %v", got)
	}
}

func TestSyncEmptyFileKeepsProduct(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPIWith(), Options{Prune: true})
	if len(e.store.apps) != 0 || len(e.secrets.secrets) != 0 {
		t.Errorf("created apps %v secrets %v with no consumers", e.store.apps, e.secrets.secrets)
	}
	if _, ok := e.store.products["orders-api"]; !ok {
		t.Error("product not created")
	}
}

func TestSyncPrune(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPIWith(bff(1, true)), Options{})
	hash := e.store.apps[bffApp].ConsumerKey
	e.store.apps["manual"] = App{Name: "manual"}
	e.store.products["manual"] = Product{Name: "manual"}

	out := e.sync(t, nil, Options{})
	if !strings.Contains(out, "--prune removes it") || len(e.store.apps) != 2 {
		t.Fatalf("removed without --prune:\n%s", out)
	}

	e.sync(t, ordersAPI(), Options{Prune: true})
	if _, ok := e.store.apps[bffApp]; ok {
		t.Error("app not removed")
	}
	if _, ok := e.store.keys[hash]; ok {
		t.Error("key not removed")
	}
	if _, ok := e.secrets.secrets[bffSecret]; ok {
		t.Error("secret not removed")
	}
	if _, ok := e.store.products["orders-api"]; ok {
		t.Error("product not removed")
	}
	if _, ok := e.store.apps["manual"]; !ok {
		t.Error("unmanaged app removed")
	}
	if _, ok := e.store.products["manual"]; !ok {
		t.Error("unmanaged product removed")
	}
}

func TestSyncDryRunChangesNothing(t *testing.T) {
	e := newEnv()
	out := e.sync(t, ordersAPIWith(bff(1, true)), Options{DryRun: true})
	if len(e.store.products)+len(e.store.apps)+len(e.store.keys)+len(e.secrets.secrets) != 0 {
		t.Errorf("dry run wrote: %+v %+v", e.store, e.secrets.secrets)
	}
	for _, want := range []string{"product orders-api: create", "app orders-api_bff: create", "secret apikey_orders-api_bff: create"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run output missing %q:\n%s", want, out)
		}
	}
}

func TestSyncTakesOverUnmanagedProduct(t *testing.T) {
	e := newEnv()
	e.store.products["orders-api"] = Product{Name: "orders-api", BasePaths: []string{"/"}}
	e.sync(t, ordersAPIWith(), Options{})
	if p := e.store.products["orders-api"]; p.ManagedBy != ManagedBy || !slices.Equal(p.BasePaths, []string{"/orders-api"}) {
		t.Errorf("product = %+v", p)
	}
}

func TestSyncRefusesUnmanagedApp(t *testing.T) {
	e := newEnv()
	e.store.apps[bffApp] = App{Name: "someone else's"}
	var out bytes.Buffer
	err := Sync(context.Background(), e.store, e.secrets, ordersAPIWith(bff(1, true)), Options{Owner: testOwner}, &out)
	if err == nil || !strings.Contains(out.String(), "remove it or rename the consumer") {
		t.Fatalf("err = %v, out:\n%s", err, out.String())
	}
	if e.store.apps[bffApp].Name != "someone else's" {
		t.Error("unmanaged app overwritten")
	}
}

func TestSyncSecretFailureLeavesNoUsableKey(t *testing.T) {
	e := newEnv()
	e.secrets.failAdd = true
	var out bytes.Buffer
	if err := Sync(context.Background(), e.store, e.secrets, ordersAPIWith(bff(1, true)), Options{Owner: testOwner}, &out); err == nil {
		t.Fatal("want an error")
	}
	if len(e.store.keys) != 0 || len(e.store.apps) != 0 {
		t.Errorf("Firestore has a key nobody can read: keys %v apps %v", e.store.keys, e.store.apps)
	}
	e.secrets.failAdd = false
	e.sync(t, ordersAPIWith(bff(1, true)), Options{})
	if len(e.store.keys) != 1 {
		t.Errorf("retry left %d keys", len(e.store.keys))
	}
}

func TestHashMatchesGateway(t *testing.T) {
	if Hash("abc") != apigeecompat.HashKey("abc") {
		t.Error("Hash differs from the hash verify_api_key looks keys up by")
	}
}

const testOwner = "proj-owner"

func ordersAPI() []API {
	return []API{{Name: "orders", BasePaths: []string{"/orders"}, Consumers: []Consumer{
		{Name: "web", Readers: []string{"serviceAccount:web@p.iam.gserviceaccount.com"}, Rotation: 1, Enabled: true},
	}}}
}

func TestSyncRecordsOwner(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPI(), Options{})
	if p := e.store.products["orders"].Project; p != testOwner {
		t.Errorf("product project = %q, want %q", p, testOwner)
	}
	if p := e.store.apps[AppID("orders", "web")].Project; p != testOwner {
		t.Errorf("app project = %q, want %q", p, testOwner)
	}
}

func TestSyncLeavesAnotherOwnersDocuments(t *testing.T) {
	e := newEnv()
	e.sync(t, ordersAPI(), Options{Owner: "proj-other"})
	var out bytes.Buffer
	if err := Sync(context.Background(), e.store, e.secrets, ordersAPI(), Options{Owner: testOwner}, &out); err == nil {
		t.Error("Sync changed another project's product and app")
	}
	if p := e.store.products["orders"].Project; p != "proj-other" {
		t.Errorf("product project changed to %q", p)
	}

	out.Reset()
	if err := Sync(context.Background(), e.store, e.secrets, []API{cliAPI("billing", "/billing", "web", "user:a@example.com")}, Options{Owner: testOwner, Prune: true}, &out); err != nil {
		t.Fatalf("prune: %v\n%s", err, out.String())
	}
	if _, ok := e.store.apps[AppID("orders", "web")]; !ok {
		t.Error("--prune removed another project's app")
	}
	if _, ok := e.store.products["orders"]; !ok {
		t.Error("--prune removed another project's product")
	}
}

func TestSyncRequiresOwner(t *testing.T) {
	e := newEnv()
	if err := Sync(context.Background(), e.store, e.secrets, nil, Options{}, &bytes.Buffer{}); err == nil {
		t.Error("Sync ran without an owner project")
	}
}
