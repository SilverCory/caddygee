package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSecurity_SRV16_PolicyCheckTimeIsBounded(t *testing.T) {
	caddyBin, _ := srvBinaries(t)
	srv2BlackholeDNS(t)
	s := &deployServer{caddyBin: caddyBin, listenAddr: ":8080"}
	var b strings.Builder
	for i := 0; i < 4; i++ {
		fmt.Fprintf(&b, "route /slow%d/* {\n\treverse_proxy https://h%d.slow.attacker.example\n}\n", i, i)
	}
	start := time.Now()
	_, _ = s.checkFragment(b.String())
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("checking one fragment with 4 upstream hostnames took %s against an unresponsive DNS server; every new instance and every sync pays this, and cold start must finish within 30s", d.Round(time.Second))
	}
}

func TestConcurrentPolicyChecksBounded(t *testing.T) {
	dir := t.TempDir()
	bin := srv2WrapCaddy(t, `mkdir `+dir+`/run.$$
n=$(ls -d `+dir+`/run.* | wc -l)
echo $n >> `+dir+`/peaks
sleep 0.5
rmdir `+dir+`/run.$$
exec "$REAL" "$@"
`)
	h := newSrvHarness(t)
	h.s.caddyBin = bin
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			h.deploy("tenant-flood", fmt.Sprintf("s%d", i), fmt.Sprintf("route /flood%d/* {\n\trespond ok\n}", i))
		}(i)
	}
	wg.Wait()
	b, _ := os.ReadFile(filepath.Join(dir, "peaks"))
	peak := 0
	for _, l := range strings.Fields(string(b)) {
		var n int
		fmt.Sscan(l, &n)
		peak = max(peak, n)
	}
	if peak > 4 {
		t.Errorf("16 concurrent /deploy requests ran %d caddy processes at once; gate 0 has no concurrency limit", peak)
	}
}
