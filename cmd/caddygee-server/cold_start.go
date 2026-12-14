package main

import (
	"context"
	"log"
	"os"
	"time"
)

const defaultColdStartTimeout = 20 * time.Second

// coldStartTimeout reads COLD_START_TIMEOUT.
func coldStartTimeout() time.Duration {
	raw := os.Getenv("COLD_START_TIMEOUT")
	if raw == "" {
		return defaultColdStartTimeout
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d <= 0 {
		log.Printf("WARNING: invalid COLD_START_TIMEOUT %q, using %s", raw, defaultColdStartTimeout)
		return defaultColdStartTimeout
	}
	return d
}

// catchUpRetry is how often an instance that started on the starting config
// retries loading the full one.
var catchUpRetry = 2 * time.Second

// coldStart writes the Caddyfile Caddy starts with and returns a channel
// closed once Caddy serves the bucket's fragments.
//
// Caddy only ever serves fragments that passed the policy and ownership
// checks. If checking every stored fragment takes longer than timeout, Caddy
// starts on the starting config instead, which serves /deploy, answers 503 on
// /health and 503 for everything else, so the instance comes up without
// serving anything unchecked. The checks carry on, and the full config is
// loaded through the admin API when they finish.
func (s *deployServer) coldStart(ctx context.Context, timeout time.Duration) <-chan struct{} {
	type built struct {
		merged, fp string
		n          int
		err        error
	}
	done := make(chan built, 1)
	go func() {
		merged, fp, n, err := s.buildCaddyfile(ctx)
		done <- built{merged, fp, n, err}
	}()
	ready := make(chan struct{})

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case b := <-done:
		if b.err == nil {
			b.err = s.writeCaddyfile(b.merged)
		}
		if b.err != nil {
			log.Printf("WARNING: cold-start merge failed: %v", b.err)
			s.writeFallbackCaddyfile()
		} else {
			s.mu.Lock()
			s.loadedFingerprint = b.fp
			s.loadedHash = hashOf(b.merged)
			s.mu.Unlock()
			log.Printf("cold start: merged %d fragment(s)", b.n)
		}
		close(ready)
		return ready
	case <-timer.C:
	}

	log.Printf("WARNING: checking the stored fragments is taking longer than COLD_START_TIMEOUT (%s); starting with no tenant routes and loading them once they are checked", timeout)
	starting, err := s.startingCaddyfile()
	if err == nil {
		err = s.writeCaddyfile(starting)
	}
	if err != nil {
		log.Printf("WARNING: writing the starting config failed: %v", err)
		s.writeFallbackCaddyfile()
	} else {
		s.mu.Lock()
		s.loadedHash = hashOf(starting)
		s.mu.Unlock()
	}
	go func() {
		defer close(ready)
		if b := <-done; b.err != nil {
			log.Printf("WARNING: cold-start merge failed: %v", b.err)
		}
		// The build above filled the policy and loadability caches, so this
		// is quick. A sync also notices fragments deployed meanwhile.
		for {
			err := s.syncOnce(ctx)
			s.mu.Lock()
			loaded := s.loadedFingerprint != ""
			s.mu.Unlock()
			if err == nil && loaded {
				log.Printf("cold start: loaded the checked fragments")
				return
			}
			if err != nil {
				log.Printf("WARNING: loading the checked fragments failed, retrying: %v", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(catchUpRetry):
			}
		}
	}()
	return ready
}

// startingCaddyfile is the config an instance serves until its fragments are
// checked: the gateway's own routes and 503 for everything else.
func (s *deployServer) startingCaddyfile() (string, error) {
	opts := s.mergeOptions()
	opts.Starting = true
	return mergeFragmentMap(map[string]string{
		notFoundObject: "\thandle {\n\t\theader Retry-After 5\n\t\trespond \"starting\" 503\n\t}",
	}, opts)
}
