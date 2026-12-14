package main

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// maxCaddyProcs caps the caddy subprocesses (adapt and validate) this server
// runs at once, across deploys, syncs and cold start. Cloud Run instances are
// small, and each process can hold a 1 MiB fragment's config in memory.
const maxCaddyProcs = 4

var caddyProcs = make(chan struct{}, maxCaddyProcs)

// runCaddy runs the caddy binary with stdin and returns its stdout, holding
// one of the maxCaddyProcs slots while it runs.
func runCaddy(ctx context.Context, bin, stdin string, args ...string) (stdout, stderr []byte, err error) {
	select {
	case caddyProcs <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("%w: %v", errCaddyIncomplete, ctx.Err())
	}
	defer func() { <-caddyProcs }()
	var out, errOut strings.Builder
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	if err != nil && !completedWithError(ctx, err) {
		err = fmt.Errorf("%w: %v", errCaddyIncomplete, err)
	}
	return []byte(out.String()), []byte(errOut.String()), err
}

// errCaddyIncomplete marks a caddy run that didn't reach a verdict: it timed
// out, was killed, or couldn't start. It says nothing about the config, so
// callers mustn't reject a fragment for it.
var errCaddyIncomplete = errors.New("caddy didn't finish")

func completedWithError(ctx context.Context, err error) bool {
	var ee *exec.ExitError
	return ctx.Err() == nil && errors.As(err, &ee) && ee.Exited()
}

// fragmentCheckWorkers is how many fragments checkFragments checks at once.
const fragmentCheckWorkers = maxCaddyProcs

// checkFragments applies the fragment policy to each distinct content, a
// few at a time, and returns the results by content hash.
func (s *deployServer) checkFragments(contents []string) map[string]policyResult {
	todo := map[string]string{}
	for _, c := range contents {
		todo[hashOf(c)] = c
	}
	results := make(map[string]policyResult, len(todo))
	var mu sync.Mutex
	work := make(chan string)
	var wg sync.WaitGroup
	for range min(fragmentCheckWorkers, len(todo)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for key := range work {
				claims, err := s.checkFragment(todo[key])
				mu.Lock()
				results[key] = policyResult{claims: claims, err: err}
				mu.Unlock()
			}
		}()
	}
	for key := range todo {
		work <- key
	}
	close(work)
	wg.Wait()
	return results
}

// baselineJSON is the adapted empty site block every fragment is compared
// with. It only depends on the listen address, so it is adapted once.
func (s *deployServer) baselineJSON() ([]byte, error) {
	s.baselineMu.Lock()
	defer s.baselineMu.Unlock()
	if s.baseline != nil {
		return s.baseline, nil
	}
	base, err := adaptJSON(s.caddy(), fmt.Sprintf("%s {\n}\n", s.listenAddr))
	if err != nil {
		return nil, err
	}
	s.baseline = base
	return base, nil
}

// caddyTimeout bounds one caddy adapt or validate run.
const caddyTimeout = 30 * time.Second
