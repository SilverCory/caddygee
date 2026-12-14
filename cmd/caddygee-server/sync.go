package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cloud.google.com/go/storage"
	"google.golang.org/api/iterator"

	"caddygee/internal/deployclient"
	"caddygee/internal/transpiler"
)

const defaultSyncInterval = 30 * time.Second

// syncInterval reads CONFIG_SYNC_INTERVAL; 0 disables the loop.
func syncInterval() time.Duration {
	raw := os.Getenv("CONFIG_SYNC_INTERVAL")
	if raw == "" {
		return defaultSyncInterval
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		log.Printf("WARNING: invalid CONFIG_SYNC_INTERVAL %q, using %s", raw, defaultSyncInterval)
		return defaultSyncInterval
	}
	return d
}

// runSync keeps this instance in step with the bucket. /deploy only reloads
// the instance that served it, so every other instance relies on this loop.
func (s *deployServer) runSync(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.syncOnce(ctx); err != nil {
				log.Printf("WARNING: config sync failed: %v", err)
			}
		}
	}
}

// syncOnce reloads Caddy if the bucket's fragments differ from what this
// instance last loaded. Listing is one API call; fragments are only
// downloaded when an object was added, removed or rewritten.
//
// The listing, reads and checks run without s.mu, so /deploy isn't blocked
// meanwhile. The result is loaded only if nothing was loaded into Caddy since
// the sync began (loadGen): otherwise it may predate a deploy this instance
// just served, and the next sync starts again from the bucket as it is then.
func (s *deployServer) syncOnce(ctx context.Context) error {
	// Read before listing: a deploy stores its fragment while holding s.mu, so
	// one that loaded Caddy before this point is in the listing.
	s.mu.Lock()
	current, gen := s.loadedFingerprint, s.loadGen
	s.mu.Unlock()
	attrs, err := s.listFragmentAttrs(ctx)
	if err != nil {
		return err
	}
	fp := fingerprintOf(attrs)
	if fp == current {
		return nil
	}

	fragments, err := s.readFragments(ctx, attrs)
	if err != nil {
		return err
	}
	plan := s.planFragments(storedFragments(attrs, fragments))
	merged, err := s.mergeLoadable(&plan)
	plan.logRejected(log.Printf)
	if err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadGen != gen {
		return nil
	}
	if hashOf(merged) != s.loadedHash {
		if err := s.caddyLoad(merged); err != nil {
			return err
		}
		s.loadGen++
		if err := os.WriteFile(s.caddyfilePath, []byte(merged), 0o644); err != nil {
			log.Printf("WARNING: could not update Caddyfile on disk: %v", err)
		}
		s.loadedHash = hashOf(merged)
		log.Printf("config sync: reloaded %d fragment(s)", len(fragments))
	}
	s.loadedFingerprint = fp
	return nil
}

func (s *deployServer) listFragmentAttrs(ctx context.Context) ([]*storage.ObjectAttrs, error) {
	var out []*storage.ObjectAttrs
	it := s.gcs.Bucket(s.bucket).Objects(ctx, nil)
	for {
		attrs, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("listing objects: %w", err)
		}
		if strings.HasSuffix(attrs.Name, ".caddyfile") {
			out = append(out, attrs)
		}
	}
	return out, nil
}

func (s *deployServer) readFragments(ctx context.Context, attrs []*storage.ObjectAttrs) (map[string]string, error) {
	result := make(map[string]string, len(attrs))
	for _, a := range attrs {
		data, err := s.readObject(ctx, a.Name)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", a.Name, err)
		}
		result[a.Name] = string(data)
	}
	return result, nil
}

// fingerprintOf identifies a set of fragment objects. GCS assigns a new
// generation on every write, so any change to the set changes the result.
func fingerprintOf(attrs []*storage.ObjectAttrs) string {
	keys := make([]string, len(attrs))
	for i, a := range attrs {
		keys[i] = fmt.Sprintf("%s@%d", a.Name, a.Generation)
	}
	sort.Strings(keys)
	return hashOf(strings.Join(keys, "\n"))
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// mergeFragmentMap merges fragments keyed by object name ("project/service.caddyfile").
func mergeFragmentMap(fragments map[string]string, opts transpiler.Options) (string, error) {
	tmpDir, err := os.MkdirTemp("", "caddygee-merge-*")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(tmpDir)

	for objName, content := range fragments {
		safeName := strings.ReplaceAll(objName, "/", "__")
		if err := os.WriteFile(filepath.Join(tmpDir, safeName), []byte(content), 0o600); err != nil {
			return "", err
		}
	}
	return transpiler.MergeFragments(tmpDir, opts)
}

// listCallerFragments writes the caller's stored fragments as a
// deployclient.ListResponse, sorted by name.
func (s *deployServer) listCallerFragments(w http.ResponseWriter, r *http.Request, projectID string) {
	ctx := r.Context()
	prefix := projectID + "/"
	resp := deployclient.ListResponse{Fragments: []deployclient.Fragment{}}
	it := s.gcs.Bucket(s.bucket).Objects(ctx, &storage.Query{Prefix: prefix})
	for {
		attrs, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			log.Printf("listing fragments for %s: %v", projectID, err)
			http.Error(w, "listing fragments failed", http.StatusInternalServerError)
			return
		}
		name, ok := strings.CutSuffix(strings.TrimPrefix(attrs.Name, prefix), ".caddyfile")
		if !ok || !deployclient.ServiceNameRE.MatchString(name) {
			continue
		}
		data, err := s.readObject(ctx, attrs.Name)
		if err != nil {
			log.Printf("reading %s: %v", attrs.Name, err)
			http.Error(w, "reading fragments failed", http.StatusInternalServerError)
			return
		}
		resp.Fragments = append(resp.Fragments, deployclient.Fragment{Name: name, SHA256: deployclient.Hash(data)})
	}
	sort.Slice(resp.Fragments, func(i, j int) bool { return resp.Fragments[i].Name < resp.Fragments[j].Name })
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *deployServer) readObject(ctx context.Context, name string) ([]byte, error) {
	rc, err := s.gcs.Bucket(s.bucket).Object(name).NewReader(ctx)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return io.ReadAll(rc)
}
