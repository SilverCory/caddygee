package apigeecompat

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(KVM{})
	httpcaddyfile.RegisterHandlerDirective("kvm", parseKVMCaddyfile)
}

// KVM is the kvm Caddy module.
// Equivalent to Apigee's KeyValueMapOperations policy.
//
// Static mode (default): baked-in key-value entries from the policy's
// <InitialEntries> are written into flow state at request time.
//
// Live mode (when firestore is configured and MapName is set):
// values are read from Firestore at request time with a 5-minute TTL cache.
// Firestore collection: "kvm", document ID: <project>__<map_name> (see kvmDocID).
// Document fields map directly to flow variable names.
//
//	kvm/{map_name}  →  { "authApiBaseUrl": "auth.example.com", ... }
//
// Live values override static entries when both are present.
type KVM struct {
	// Entries maps flow variable name → static value.
	// Written into flow state at every request.
	Entries map[string]string `json:"entries,omitempty"`

	// MapName is the Firestore document ID in the "kvm" collection.
	// When set and Firestore is configured, live values are fetched and cached.
	MapName string `json:"map_name,omitempty"`

	// Collection is the Firestore collection name (default: "kvm").
	Collection string `json:"collection,omitempty"`

	// CacheTTLSeconds is how long to cache Firestore values (default: 300).
	CacheTTLSeconds int `json:"cache_ttl_seconds,omitempty"`

	logger   *zap.Logger
	fsClient *firestore.Client
	kvCache  *ttlCache[map[string]string]
}

// CaddyModule returns the Caddy module metadata.
func (KVM) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.kvm",
		New: func() caddy.Module { return new(KVM) },
	}
}

// Provision sets up logging and optionally the Firestore client.
func (k *KVM) Provision(ctx caddy.Context) error {
	k.logger = ctx.Logger()
	if k.Collection == "" {
		k.Collection = "kvm"
	}
	if strings.ContainsAny(k.MapName, "/\x00") || strings.HasPrefix(k.MapName, "__") {
		return fmt.Errorf("kvm: map_name %q may not contain \"/\" or start with \"__\"", k.MapName)
	}
	if len(k.Entries) == 0 && k.MapName == "" {
		k.logger.Warn("kvm: no entries and no map_name — this handler is a no-op")
	}
	if app, ok := GetFirestoreApp(ctx); ok && k.MapName != "" {
		k.fsClient = app.Client()
		ttl := time.Duration(k.CacheTTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = 5 * time.Minute
		}
		k.kvCache = newTTLCache[map[string]string](ttl)
		k.logger.Info("kvm: Firestore live mode enabled",
			zap.String("map", k.MapName),
			zap.String("collection", k.Collection),
			zap.Duration("cache_ttl", ttl))
	}
	return nil
}

// ServeHTTP writes KVM entries into the request flow state.
// Static entries are applied first; live Firestore values overlay them.
func (k *KVM) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	fs, ok := GetFlowState(r.Context())
	if !ok {
		return next.ServeHTTP(w, r)
	}

	// Static entries first.
	for key, val := range k.Entries {
		fs.Set(key, val)
	}

	// Live Firestore overlay.
	if k.fsClient != nil {
		if live, err := k.fetchLive(r.Context(), kvmDocID(tenantProject(r), k.MapName)); err != nil {
			k.logger.Warn("kvm: Firestore read failed, using static values",
				zap.String("map", k.MapName), zap.Error(err))
		} else {
			for key, val := range live {
				if reservedFlowVar(key) {
					continue
				}
				fs.Set(key, val)
			}
			debugLog(r, k.logger, "kvm: live entries applied",
				zap.String("map", k.MapName),
				zap.Int("count", len(live)),
			)
		}
	} else if len(k.Entries) > 0 {
		debugLog(r, k.logger, "kvm: static entries applied",
			zap.Int("count", len(k.Entries)),
		)
	}

	return next.ServeHTTP(w, r)
}

func (k *KVM) fetchLive(ctx context.Context, docID string) (map[string]string, error) {
	if cached, ok := k.kvCache.Get(docID); ok {
		return *cached, nil
	}

	snap, err := k.fsClient.Collection(k.Collection).Doc(docID).Get(ctx)
	if err != nil {
		return nil, err
	}

	raw := snap.Data()
	result := make(map[string]string, len(raw))
	for k, v := range raw {
		if s, ok := v.(string); ok {
			result[k] = s
		}
	}
	k.kvCache.Set(docID, &result)
	return result, nil
}

func parseKVMCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var k KVM
	for h.Next() {
		_ = h.RemainingArgs()
		for h.NextBlock(0) {
			switch h.Val() {
			case "entry":
				args := h.RemainingArgs()
				if len(args) < 2 {
					return nil, h.ArgErr()
				}
				if k.Entries == nil {
					k.Entries = make(map[string]string)
				}
				k.Entries[args[0]] = args[1]
			case "map_name":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				k.MapName = h.Val()
			case "cache_ttl_seconds":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				if _, err := fmt.Sscanf(h.Val(), "%d", &k.CacheTTLSeconds); err != nil {
					return nil, h.Errf("invalid cache_ttl_seconds value %q: %v", h.Val(), err)
				}
			default:
				return nil, h.Errf("unrecognised subdirective %q", h.Val())
			}
		}
	}
	return &k, nil
}

// Interface guards.
var (
	_ caddy.Module                = KVM{}
	_ caddy.Provisioner           = (*KVM)(nil)
	_ caddyhttp.MiddlewareHandler = (*KVM)(nil)
	_ caddyfile.Unmarshaler       = (*KVM)(nil)
)

// UnmarshalCaddyfile satisfies the interface.
func (k *KVM) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { return nil }

// Compile-time check that fmt is used.
var _ = fmt.Sprintf

// Compile-time check that firestore is used.
var _ *firestore.Client

// kvmDocID is the Firestore document holding a map. Routes deployed through
// caddygee-server read only their own project's maps, stored as
// <project>__<map_name>.
func kvmDocID(project, mapName string) string {
	if project == "" {
		return mapName
	}
	return project + "__" + mapName
}
