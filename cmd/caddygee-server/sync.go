package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"cloud.google.com/go/storage"
	"google.golang.org/api/iterator"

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
func (s *deployServer) syncOnce(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	attrs, err := s.listFragmentAttrs(ctx)
	if err != nil {
		return err
	}
	fp := fingerprintOf(attrs)
	if fp == s.loadedFingerprint {
		return nil
	}

	fragments, err := s.readFragments(ctx, attrs)
	if err != nil {
		return err
	}
	merged, err := mergeFragmentMap(fragments, s.mergeOptions())
	if err != nil {
		return err
	}
	if hashOf(merged) != s.loadedHash {
		if err := s.caddyLoad(merged); err != nil {
			return err
		}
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
	bkt := s.gcs.Bucket(s.bucket)
	result := make(map[string]string, len(attrs))
	for _, a := range attrs {
		rc, err := bkt.Object(a.Name).NewReader(ctx)
		if err != nil {
			return nil, fmt.Errorf("reading %s: %w", a.Name, err)
		}
		data, err := io.ReadAll(rc)
		rc.Close()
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
