package apikeys

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/iterator"
	secretmanager "google.golang.org/api/secretmanager/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The collections verify_api_key reads.
const (
	productsCollection = "api_products"
	appsCollection     = "apps"
	keysCollection     = "api_keys"
)

// FirestoreStore is a Store backed by a Firestore database.
type FirestoreStore struct{ c *firestore.Client }

func NewFirestoreStore(c *firestore.Client) *FirestoreStore { return &FirestoreStore{c: c} }

func get[T any](ctx context.Context, c *firestore.Client, coll, id string) (*T, error) {
	snap, err := c.Collection(coll).Doc(id).Get(ctx)
	if status.Code(err) == codes.NotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var v T
	if err := snap.DataTo(&v); err != nil {
		return nil, fmt.Errorf("decoding %s/%s: %w", coll, id, err)
	}
	return &v, nil
}

func set(ctx context.Context, c *firestore.Client, coll, id string, v any) error {
	_, err := c.Collection(coll).Doc(id).Set(ctx, v)
	return err
}

func del(ctx context.Context, c *firestore.Client, coll, id string) error {
	_, err := c.Collection(coll).Doc(id).Delete(ctx)
	return err
}

func managed[T any](ctx context.Context, c *firestore.Client, coll string) (map[string]T, error) {
	out := map[string]T{}
	it := c.Collection(coll).Where("managed_by", "==", ManagedBy).Documents(ctx)
	defer it.Stop()
	for {
		snap, err := it.Next()
		if errors.Is(err, iterator.Done) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		var v T
		if err := snap.DataTo(&v); err != nil {
			return nil, fmt.Errorf("decoding %s/%s: %w", coll, snap.Ref.ID, err)
		}
		out[snap.Ref.ID] = v
	}
}

func (f *FirestoreStore) GetProduct(ctx context.Context, id string) (*Product, error) {
	return get[Product](ctx, f.c, productsCollection, id)
}
func (f *FirestoreStore) SetProduct(ctx context.Context, id string, p Product) error {
	return set(ctx, f.c, productsCollection, id, p)
}
func (f *FirestoreStore) DeleteProduct(ctx context.Context, id string) error {
	return del(ctx, f.c, productsCollection, id)
}
func (f *FirestoreStore) ManagedProducts(ctx context.Context) (map[string]Product, error) {
	return managed[Product](ctx, f.c, productsCollection)
}
func (f *FirestoreStore) GetApp(ctx context.Context, id string) (*App, error) {
	return get[App](ctx, f.c, appsCollection, id)
}
func (f *FirestoreStore) SetApp(ctx context.Context, id string, a App) error {
	return set(ctx, f.c, appsCollection, id, a)
}
func (f *FirestoreStore) DeleteApp(ctx context.Context, id string) error {
	return del(ctx, f.c, appsCollection, id)
}
func (f *FirestoreStore) ManagedApps(ctx context.Context) (map[string]App, error) {
	return managed[App](ctx, f.c, appsCollection)
}
func (f *FirestoreStore) GetKey(ctx context.Context, hash string) (*Key, error) {
	return get[Key](ctx, f.c, keysCollection, hash)
}
func (f *FirestoreStore) SetKey(ctx context.Context, hash string, k Key) error {
	return set(ctx, f.c, keysCollection, hash, k)
}
func (f *FirestoreStore) DeleteKey(ctx context.Context, hash string) error {
	return del(ctx, f.c, keysCollection, hash)
}

const accessorRole = "roles/secretmanager.secretAccessor"

// SecretManager is a Secrets backed by Secret Manager in one project, with
// each secret replicated to one location.
type SecretManager struct {
	svc      *secretmanager.Service
	project  string
	location string
}

func NewSecretManager(svc *secretmanager.Service, project, location string) *SecretManager {
	return &SecretManager{svc: svc, project: project, location: location}
}

func (m *SecretManager) name(id string) string {
	return fmt.Sprintf("projects/%s/secrets/%s", m.project, id)
}

// Secret labels Create sets. Label values allow only lowercase letters,
// digits, - and _, so ManagedBy itself can't be one.
const (
	managedByLabel = "managed-by"
	managedByValue = "caddygee-cli"
	ownerLabel     = "caddygee-owner"
)

func (m *SecretManager) Lookup(ctx context.Context, id string) (*SecretInfo, error) {
	s, err := m.svc.Projects.Secrets.Get(m.name(id)).Context(ctx).Do()
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &SecretInfo{Managed: s.Labels[managedByLabel] == managedByValue, Owner: s.Labels[ownerLabel]}, nil
}

func (m *SecretManager) Create(ctx context.Context, id, owner string) error {
	secret := &secretmanager.Secret{
		Labels: map[string]string{managedByLabel: managedByValue, ownerLabel: owner},
		Replication: &secretmanager.Replication{UserManaged: &secretmanager.UserManaged{
			Replicas: []*secretmanager.Replica{{Location: m.location}},
		}},
	}
	_, err := m.svc.Projects.Secrets.Create("projects/"+m.project, secret).SecretId(id).Context(ctx).Do()
	return err
}

func (m *SecretManager) AddVersion(ctx context.Context, id string, payload []byte) error {
	req := &secretmanager.AddSecretVersionRequest{Payload: &secretmanager.SecretPayload{
		Data: base64.StdEncoding.EncodeToString(payload),
	}}
	_, err := m.svc.Projects.Secrets.AddVersion(m.name(id), req).Context(ctx).Do()
	return err
}

func (m *SecretManager) Readers(ctx context.Context, id string) ([]string, error) {
	p, err := m.svc.Projects.Secrets.GetIamPolicy(m.name(id)).Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	for _, b := range p.Bindings {
		if b.Role == accessorRole && b.Condition == nil {
			return b.Members, nil
		}
	}
	return nil, nil
}

// SetReaders replaces the unconditional secretAccessor binding, leaving
// other bindings alone.
func (m *SecretManager) SetReaders(ctx context.Context, id string, members []string) error {
	p, err := m.svc.Projects.Secrets.GetIamPolicy(m.name(id)).Context(ctx).Do()
	if err != nil {
		return err
	}
	bindings := make([]*secretmanager.Binding, 0, len(p.Bindings)+1)
	for _, b := range p.Bindings {
		if b.Role != accessorRole || b.Condition != nil {
			bindings = append(bindings, b)
		}
	}
	if len(members) > 0 {
		bindings = append(bindings, &secretmanager.Binding{Role: accessorRole, Members: members})
	}
	p.Bindings = bindings
	_, err = m.svc.Projects.Secrets.SetIamPolicy(m.name(id), &secretmanager.SetIamPolicyRequest{Policy: p}).Context(ctx).Do()
	return err
}

func (m *SecretManager) Delete(ctx context.Context, id string) error {
	_, err := m.svc.Projects.Secrets.Delete(m.name(id)).Context(ctx).Do()
	var gerr *googleapi.Error
	if errors.As(err, &gerr) && gerr.Code == http.StatusNotFound {
		return nil
	}
	return err
}
