package apikeys

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"google.golang.org/api/option"
	secretmanager "google.golang.org/api/secretmanager/v1"
)

// smServer is enough of the Secret Manager v1 REST API for SecretManager.
type smServer struct {
	mu      sync.Mutex
	secrets map[string]*secretmanager.Secret // by secret ID
	policy  map[string]*secretmanager.Policy
	created *secretmanager.Secret
}

func (f *smServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	const prefix = "/v1/projects/my-project/secrets"
	path := strings.TrimPrefix(r.URL.Path, prefix)
	id, action, _ := strings.Cut(strings.TrimPrefix(path, "/"), ":")
	switch {
	case path == "" && r.Method == http.MethodPost:
		var s secretmanager.Secret
		_ = json.NewDecoder(r.Body).Decode(&s)
		id := r.URL.Query().Get("secretId")
		s.Name = "projects/my-project/secrets/" + id
		f.secrets[id], f.created = &s, &s
		_ = json.NewEncoder(w).Encode(&s)
	case f.secrets[id] == nil:
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":{"code":404,"message":"not found"}}`)
	case action == "" && r.Method == http.MethodGet:
		_ = json.NewEncoder(w).Encode(f.secrets[id])
	case action == "" && r.Method == http.MethodDelete:
		delete(f.secrets, id)
		_, _ = io.WriteString(w, "{}")
	case action == "addVersion":
		_, _ = io.WriteString(w, `{"name":"projects/my-project/secrets/`+id+`/versions/1"}`)
	case action == "getIamPolicy":
		p := f.policy[id]
		if p == nil {
			p = &secretmanager.Policy{}
		}
		_ = json.NewEncoder(w).Encode(p)
	case action == "setIamPolicy":
		var req secretmanager.SetIamPolicyRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		f.policy[id] = req.Policy
		_ = json.NewEncoder(w).Encode(req.Policy)
	default:
		http.NotFound(w, r)
	}
}

func newSMTest(t *testing.T) (*SecretManager, *smServer) {
	t.Helper()
	fake := &smServer{secrets: map[string]*secretmanager.Secret{}, policy: map[string]*secretmanager.Policy{}}
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	svc, err := secretmanager.NewService(context.Background(), option.WithEndpoint(srv.URL+"/"), option.WithoutAuthentication(), option.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return NewSecretManager(svc, "my-project", "us-east4"), fake
}

func TestSecretManagerLookupReadsLabels(t *testing.T) {
	m, fake := newSMTest(t)
	ctx := context.Background()
	fake.secrets["managed"] = &secretmanager.Secret{Labels: map[string]string{"managed-by": "caddygee-cli", "caddygee-owner": "orders-project"}}
	fake.secrets["legacy"] = &secretmanager.Secret{Labels: map[string]string{"managed-by": "caddygee-cli"}}
	fake.secrets["unlabelled"] = &secretmanager.Secret{}
	fake.secrets["other-tool"] = &secretmanager.Secret{Labels: map[string]string{"managed-by": "terraform", "caddygee-owner": "orders-project"}}

	for id, want := range map[string]*SecretInfo{
		"managed":    {Managed: true, Owner: "orders-project"},
		"legacy":     {Managed: true},
		"unlabelled": {},
		"other-tool": {Owner: "orders-project"},
		"missing":    nil,
	} {
		got, err := m.Lookup(ctx, id)
		if err != nil {
			t.Fatalf("Lookup(%s): %v", id, err)
		}
		if (got == nil) != (want == nil) || (got != nil && *got != *want) {
			t.Errorf("Lookup(%s) = %+v; want %+v", id, got, want)
		}
	}
}

func TestSecretManagerCreateLabelsOwner(t *testing.T) {
	m, fake := newSMTest(t)
	if err := m.Create(context.Background(), "apikey_orders_web", "orders-project"); err != nil {
		t.Fatal(err)
	}
	if fake.created == nil {
		t.Fatal("no secret created")
	}
	if l := fake.created.Labels; l["managed-by"] != "caddygee-cli" || l["caddygee-owner"] != "orders-project" {
		t.Errorf("created secret labels %v; want managed-by and caddygee-owner set, so Lookup recognises it", l)
	}
	info, err := m.Lookup(context.Background(), "apikey_orders_web")
	if err != nil || info == nil || !info.Managed || info.Owner != "orders-project" {
		t.Errorf("Lookup after Create = %+v, %v", info, err)
	}
	if r := fake.created.Replication; r == nil || r.UserManaged == nil || len(r.UserManaged.Replicas) != 1 || r.UserManaged.Replicas[0].Location != "us-east4" {
		t.Errorf("created secret replication %+v; want one replica in us-east4", r)
	}
}

func TestSecretManagerSetReadersReplacesOnlyTheAccessorBinding(t *testing.T) {
	m, fake := newSMTest(t)
	ctx := context.Background()
	fake.secrets["s"] = &secretmanager.Secret{}
	fake.policy["s"] = &secretmanager.Policy{Bindings: []*secretmanager.Binding{
		{Role: accessorRole, Members: []string{"user:old@example.com"}},
		{Role: "roles/secretmanager.viewer", Members: []string{"group:ops@example.com"}},
	}}

	if err := m.SetReaders(ctx, "s", []string{"user:new@example.com"}); err != nil {
		t.Fatal(err)
	}
	readers, err := m.Readers(ctx, "s")
	if err != nil || !slices.Equal(readers, []string{"user:new@example.com"}) {
		t.Errorf("Readers after SetReaders = %v, %v; want only the new reader", readers, err)
	}
	var viewer bool
	for _, b := range fake.policy["s"].Bindings {
		if b.Role == "roles/secretmanager.viewer" && slices.Equal(b.Members, []string{"group:ops@example.com"}) {
			viewer = true
		}
	}
	if !viewer {
		t.Errorf("SetReaders dropped an unrelated binding: %+v", fake.policy["s"].Bindings)
	}

	if err := m.SetReaders(ctx, "s", nil); err != nil {
		t.Fatal(err)
	}
	if readers, _ := m.Readers(ctx, "s"); len(readers) != 0 {
		t.Errorf("SetReaders(nil) left readers %v", readers)
	}
}

func TestSecretManagerDeleteMissingIsNotAnError(t *testing.T) {
	m, fake := newSMTest(t)
	fake.secrets["s"] = &secretmanager.Secret{}
	if err := m.Delete(context.Background(), "s"); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete(context.Background(), "s"); err != nil {
		t.Errorf("deleting a secret that's already gone: %v", err)
	}
}
