package main

import (
	"testing"
	"time"

	"cloud.google.com/go/storage"
)

func TestFingerprintOf(t *testing.T) {
	a := []*storage.ObjectAttrs{{Name: "p/a.caddyfile", Generation: 1}, {Name: "p/b.caddyfile", Generation: 2}}
	reordered := []*storage.ObjectAttrs{a[1], a[0]}
	rewritten := []*storage.ObjectAttrs{{Name: "p/a.caddyfile", Generation: 3}, a[1]}

	if fingerprintOf(a) != fingerprintOf(reordered) {
		t.Error("fingerprint depends on listing order")
	}
	if fingerprintOf(a) == fingerprintOf(rewritten) {
		t.Error("rewriting an object did not change the fingerprint")
	}
	if fingerprintOf(a) == fingerprintOf(a[:1]) {
		t.Error("removing an object did not change the fingerprint")
	}
}

func TestSyncInterval(t *testing.T) {
	for raw, want := range map[string]time.Duration{
		"":     defaultSyncInterval,
		"5s":   5 * time.Second,
		"0":    0,
		"-1s":  defaultSyncInterval,
		"junk": defaultSyncInterval,
	} {
		t.Setenv("CONFIG_SYNC_INTERVAL", raw)
		if got := syncInterval(); got != want {
			t.Errorf("CONFIG_SYNC_INTERVAL=%q: got %s, want %s", raw, got, want)
		}
	}
}

func TestCallerAllowed(t *testing.T) {
	open := &deployServer{allowedCallers: parseAllowedCallers("")}
	if !open.callerAllowed("anyone@other-project.iam.gserviceaccount.com") {
		t.Error("empty allowlist should allow any caller")
	}

	s := &deployServer{allowedCallers: parseAllowedCallers("deployer@p.iam.gserviceaccount.com, Ops@p.iam.gserviceaccount.com")}
	for email, want := range map[string]bool{
		"deployer@p.iam.gserviceaccount.com": true,
		"ops@p.iam.gserviceaccount.com":      true,
		"intruder@x.iam.gserviceaccount.com": false,
	} {
		if got := s.callerAllowed(email); got != want {
			t.Errorf("callerAllowed(%q) = %v, want %v", email, got, want)
		}
	}
}
