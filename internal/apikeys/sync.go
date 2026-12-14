package apikeys

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"sort"
)

// ManagedBy marks the Firestore documents Sync owns. Documents without it are
// never changed or removed, except products, which carry no secrets and are
// taken over when a consumers file names them.
const ManagedBy = "caddygee-cli consumers"

// Product is an api_products document.
type Product struct {
	Name          string   `firestore:"name"`
	BasePaths     []string `firestore:"base_paths"`
	QuotaLimit    int64    `firestore:"quota_limit"`
	QuotaInterval int64    `firestore:"quota_interval"`
	QuotaTimeUnit string   `firestore:"quota_timeunit"`
	ManagedBy     string   `firestore:"managed_by"`
	// Project owns the product. The gateway only accepts its keys on that
	// project's routes.
	Project string `firestore:"project"`
}

// App is an apps document. ConsumerKey is the hash of its current key.
type App struct {
	Name        string   `firestore:"name"`
	DeveloperID string   `firestore:"developer_id"`
	Status      string   `firestore:"status"`
	ProductIDs  []string `firestore:"product_ids"`
	ConsumerKey string   `firestore:"consumer_key"`
	Rotation    int64    `firestore:"rotation"`
	Secret      string   `firestore:"secret"`
	ManagedBy   string   `firestore:"managed_by"`
	Project     string   `firestore:"project"`
}

// Key is an api_keys document, stored under the key's hash.
type Key struct {
	AppID   string `firestore:"app_id"`
	Enabled bool   `firestore:"enabled"`
}

// Store reads and writes the Firestore documents. Get methods return nil
// without an error when the document doesn't exist.
type Store interface {
	GetProduct(ctx context.Context, id string) (*Product, error)
	SetProduct(ctx context.Context, id string, p Product) error
	DeleteProduct(ctx context.Context, id string) error
	ManagedProducts(ctx context.Context) (map[string]Product, error)

	GetApp(ctx context.Context, id string) (*App, error)
	SetApp(ctx context.Context, id string, a App) error
	DeleteApp(ctx context.Context, id string) error
	ManagedApps(ctx context.Context) (map[string]App, error)

	GetKey(ctx context.Context, hash string) (*Key, error)
	SetKey(ctx context.Context, hash string, k Key) error
	DeleteKey(ctx context.Context, hash string) error
}

// Secrets manages the Secret Manager secret that holds each app's key.
type Secrets interface {
	// Lookup returns nil when the secret doesn't exist.
	Lookup(ctx context.Context, id string) (*SecretInfo, error)
	// Create labels the secret as created by Sync for owner.
	Create(ctx context.Context, id, owner string) error
	AddVersion(ctx context.Context, id string, payload []byte) error
	// Readers returns the members of the secret's secretAccessor binding.
	Readers(ctx context.Context, id string) ([]string, error)
	SetReaders(ctx context.Context, id string, members []string) error
	Delete(ctx context.Context, id string) error
}

// SecretInfo is what Sync needs to know about an existing secret.
type SecretInfo struct {
	// Managed is true when the secret carries the label Create sets.
	Managed bool
	// Owner is the project Create recorded.
	Owner string
}

// Options controls Sync.
type Options struct {
	// Prune removes managed apps, keys, secrets and products that apis
	// doesn't list.
	Prune  bool
	DryRun bool
	// Owner is the project whose routes use these products: the project that
	// deploys the proxies. Products and apps record it, Sync won't change a
	// document owned by another project, and Prune only removes Owner's.
	Owner string
}

// Hash is the api_keys document ID for a key; verify_api_key looks keys up by it.
func Hash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// NewKey returns a random key: 32 bytes, base32 without padding.
func NewKey() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

type syncer struct {
	store   Store
	secrets Secrets
	opts    Options
	out     io.Writer
	newKey  func() (string, error)
}

// Sync makes the Firestore documents and secrets match apis. Each project is
// one environment, so apis should come from that environment's consumers
// files. It reports each change to out and carries on after a failure,
// returning an error if any change failed.
func Sync(ctx context.Context, store Store, secrets Secrets, apis []API, opts Options, out io.Writer) error {
	if opts.Owner == "" {
		return fmt.Errorf("an owner project is required")
	}
	// A mistyped --file or --dir finds no consumers files; pruning would then
	// permanently delete every key secret the owner has.
	if opts.Prune && len(apis) == 0 {
		return fmt.Errorf("no consumers files found; --prune would remove every app, key and secret of project %s", opts.Owner)
	}
	s := &syncer{store: store, secrets: secrets, opts: opts, out: out, newKey: NewKey}
	return s.run(ctx, apis)
}

func (s *syncer) run(ctx context.Context, apis []API) error {
	var errs []error
	report := func(err error) {
		if err != nil {
			fmt.Fprintf(s.out, "ERROR: %v\n", err)
			errs = append(errs, err)
		}
	}

	wantProducts := map[string]bool{}
	wantApps := map[string]bool{}
	for _, api := range apis {
		wantProducts[api.Name] = true
		report(s.syncProduct(ctx, api))
		for _, c := range api.Consumers {
			id := AppID(api.Name, c.Name)
			wantApps[id] = true
			report(s.syncApp(ctx, api.Name, id, c))
		}
	}

	apps, err := s.store.ManagedApps(ctx)
	if err != nil {
		report(fmt.Errorf("listing managed apps: %w", err))
	}
	for _, id := range sortedKeys(apps) {
		if !wantApps[id] && apps[id].Project == s.opts.Owner {
			report(s.removeApp(ctx, id, apps[id]))
		}
	}
	products, err := s.store.ManagedProducts(ctx)
	if err != nil {
		report(fmt.Errorf("listing managed products: %w", err))
	}
	for _, id := range sortedKeys(products) {
		if !wantProducts[id] && products[id].Project == s.opts.Owner {
			report(s.removeProduct(ctx, id))
		}
	}

	if len(errs) > 0 {
		return fmt.Errorf("%d change(s) failed", len(errs))
	}
	return nil
}

func (s *syncer) logf(format string, args ...any) {
	prefix := ""
	if s.opts.DryRun {
		prefix = "[dry run] "
	}
	fmt.Fprintf(s.out, prefix+format+"\n", args...)
}

func (s *syncer) syncProduct(ctx context.Context, api API) error {
	want := Product{
		Name:          api.Name,
		BasePaths:     api.BasePaths,
		QuotaLimit:    api.QuotaLimit,
		QuotaInterval: api.QuotaInterval,
		QuotaTimeUnit: api.QuotaTimeUnit,
		ManagedBy:     ManagedBy,
		Project:       s.opts.Owner,
	}
	cur, err := s.store.GetProduct(ctx, api.Name)
	if err != nil {
		return fmt.Errorf("product %s: %w", api.Name, err)
	}
	if cur != nil && cur.Project != "" && cur.Project != s.opts.Owner {
		return fmt.Errorf("product %s belongs to project %s; rename the proxy folder", api.Name, cur.Project)
	}
	switch {
	case cur == nil:
		s.logf("product %s: create, base paths %v", api.Name, want.BasePaths)
	case cur.ManagedBy != ManagedBy:
		s.logf("product %s: take over existing document, base paths %v", api.Name, want.BasePaths)
	case !productEqual(*cur, want):
		s.logf("product %s: update, base paths %v", api.Name, want.BasePaths)
	default:
		return nil
	}
	if s.opts.DryRun {
		return nil
	}
	if err := s.store.SetProduct(ctx, api.Name, want); err != nil {
		return fmt.Errorf("product %s: %w", api.Name, err)
	}
	return nil
}

func (s *syncer) syncApp(ctx context.Context, api, id string, c Consumer) error {
	secretID := SecretID(id)
	cur, err := s.store.GetApp(ctx, id)
	if err != nil {
		return fmt.Errorf("app %s: %w", id, err)
	}
	if cur != nil && cur.ManagedBy != ManagedBy {
		return fmt.Errorf("app %s: a document not created by %s already has this ID; remove it or rename the consumer", id, ManagedBy)
	}
	if cur != nil && cur.Project != s.opts.Owner {
		return fmt.Errorf("app %s belongs to project %q; rename the consumer", id, cur.Project)
	}
	info, err := s.secrets.Lookup(ctx, secretID)
	if err != nil {
		return fmt.Errorf("secret %s: %w", secretID, err)
	}
	// Adopting a secret Sync didn't create would hand its existing versions to
	// the consumer's readers.
	if info != nil && !info.Managed {
		return fmt.Errorf("secret %s exists but wasn't created by %s; remove it or rename the consumer", secretID, ManagedBy)
	}
	// Secrets created before the owner label have none; this owner's app
	// document, checked above, vouches for them.
	if info != nil && info.Owner != s.opts.Owner && !(info.Owner == "" && cur != nil) {
		return fmt.Errorf("secret %s belongs to project %q; rename the consumer", secretID, info.Owner)
	}
	exists := info != nil

	status := "revoked"
	if c.Enabled {
		status = "approved"
	}
	want := App{
		Name:        c.Name,
		DeveloperID: c.Name,
		Status:      status,
		ProductIDs:  []string{api},
		Rotation:    c.Rotation,
		Secret:      secretID,
		ManagedBy:   ManagedBy,
		Project:     s.opts.Owner,
	}

	var key *Key
	if cur != nil && cur.ConsumerKey != "" {
		if key, err = s.store.GetKey(ctx, cur.ConsumerKey); err != nil {
			return fmt.Errorf("app %s: reading its key: %w", id, err)
		}
	}

	switch {
	case cur == nil:
		s.logf("app %s: create, mint key into secret %s", id, secretID)
	case cur.Rotation != c.Rotation:
		s.logf("app %s: rotation %d -> %d, mint new key and revoke the old one", id, cur.Rotation, c.Rotation)
	case key == nil || !exists:
		s.logf("app %s: key or secret missing, mint new key", id)
	default:
		return s.updateApp(ctx, id, *cur, *key, want, c.Readers)
	}

	if s.opts.DryRun {
		if !exists {
			s.logf("secret %s: create, readers %v", secretID, c.Readers)
			return nil
		}
		return s.setReaders(ctx, secretID, c.Readers)
	}
	if !exists {
		if err := s.secrets.Create(ctx, secretID, s.opts.Owner); err != nil {
			return fmt.Errorf("secret %s: creating: %w", secretID, err)
		}
	}
	if err := s.setReaders(ctx, secretID, c.Readers); err != nil {
		return err
	}
	raw, err := s.newKey()
	if err != nil {
		return fmt.Errorf("app %s: generating key: %w", id, err)
	}
	// The secret gets the key before Firestore accepts it, so a failure part
	// way leaves at worst an unused secret version, never a key nobody can read.
	if err := s.secrets.AddVersion(ctx, secretID, []byte(raw)); err != nil {
		return fmt.Errorf("secret %s: adding version: %w", secretID, err)
	}
	hash := Hash(raw)
	if err := s.store.SetKey(ctx, hash, Key{AppID: id, Enabled: c.Enabled}); err != nil {
		return fmt.Errorf("app %s: storing key: %w", id, err)
	}
	want.ConsumerKey = hash
	if err := s.store.SetApp(ctx, id, want); err != nil {
		return fmt.Errorf("app %s: %w", id, err)
	}
	if cur != nil && cur.ConsumerKey != "" && cur.ConsumerKey != hash {
		if err := s.store.DeleteKey(ctx, cur.ConsumerKey); err != nil {
			return fmt.Errorf("app %s: revoking old key: %w", id, err)
		}
	}
	return nil
}

func (s *syncer) updateApp(ctx context.Context, id string, cur App, key Key, want App, readers []string) error {
	want.ConsumerKey = cur.ConsumerKey
	if key.Enabled != (want.Status == "approved") || key.AppID != id {
		s.logf("app %s: key enabled=%v", id, want.Status == "approved")
		if !s.opts.DryRun {
			if err := s.store.SetKey(ctx, cur.ConsumerKey, Key{AppID: id, Enabled: want.Status == "approved"}); err != nil {
				return fmt.Errorf("app %s: updating key: %w", id, err)
			}
		}
	}
	if !appEqual(cur, want) {
		s.logf("app %s: update, status %s", id, want.Status)
		if !s.opts.DryRun {
			if err := s.store.SetApp(ctx, id, want); err != nil {
				return fmt.Errorf("app %s: %w", id, err)
			}
		}
	}
	return s.setReaders(ctx, want.Secret, readers)
}

func (s *syncer) setReaders(ctx context.Context, secretID string, want []string) error {
	cur, err := s.secrets.Readers(ctx, secretID)
	if err != nil {
		return fmt.Errorf("secret %s: reading readers: %w", secretID, err)
	}
	if slices.Equal(sortedUnique(cur), want) {
		return nil
	}
	s.logf("secret %s: readers %v", secretID, want)
	if s.opts.DryRun {
		return nil
	}
	if err := s.secrets.SetReaders(ctx, secretID, want); err != nil {
		return fmt.Errorf("secret %s: setting readers: %w", secretID, err)
	}
	return nil
}

func (s *syncer) removeApp(ctx context.Context, id string, app App) error {
	if !s.opts.Prune {
		s.logf("app %s: not in any consumers file; --prune removes it", id)
		return nil
	}
	s.logf("app %s: remove, with its key and secret %s", id, app.Secret)
	if s.opts.DryRun {
		return nil
	}
	if app.ConsumerKey != "" {
		if err := s.store.DeleteKey(ctx, app.ConsumerKey); err != nil {
			return fmt.Errorf("app %s: revoking key: %w", id, err)
		}
	}
	if app.Secret != "" {
		if err := s.secrets.Delete(ctx, app.Secret); err != nil {
			return fmt.Errorf("secret %s: deleting: %w", app.Secret, err)
		}
	}
	if err := s.store.DeleteApp(ctx, id); err != nil {
		return fmt.Errorf("app %s: %w", id, err)
	}
	return nil
}

func (s *syncer) removeProduct(ctx context.Context, id string) error {
	if !s.opts.Prune {
		s.logf("product %s: not in any consumers file; --prune removes it", id)
		return nil
	}
	s.logf("product %s: remove", id)
	if s.opts.DryRun {
		return nil
	}
	if err := s.store.DeleteProduct(ctx, id); err != nil {
		return fmt.Errorf("product %s: %w", id, err)
	}
	return nil
}

func productEqual(a, b Product) bool {
	return a.Name == b.Name && slices.Equal(a.BasePaths, b.BasePaths) &&
		a.QuotaLimit == b.QuotaLimit && a.QuotaInterval == b.QuotaInterval &&
		a.QuotaTimeUnit == b.QuotaTimeUnit && a.ManagedBy == b.ManagedBy && a.Project == b.Project
}

func appEqual(a, b App) bool {
	return a.Name == b.Name && a.DeveloperID == b.DeveloperID && a.Status == b.Status &&
		slices.Equal(a.ProductIDs, b.ProductIDs) && a.ConsumerKey == b.ConsumerKey &&
		a.Rotation == b.Rotation && a.Secret == b.Secret && a.ManagedBy == b.ManagedBy && a.Project == b.Project
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
