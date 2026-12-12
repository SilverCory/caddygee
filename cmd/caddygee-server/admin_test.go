package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestCaddyLoadOverUnixSocket runs Caddy with its admin API on a Unix socket
// and checks the deploy server can load a config through it.
func TestCaddyLoadOverUnixSocket(t *testing.T) {
	caddyBin, _ := srvBinaries(t)
	dir, err := os.MkdirTemp("", "cga")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "a.sock")
	addr := "unix/" + sock

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := l.Addr().String()
	l.Close()

	cfg := "{\n\tadmin " + addr + "\n\tauto_https off\n}\n\nhttp://" + listen + " {\n\trespond \"first\"\n}\n"
	cfgPath := filepath.Join(dir, "Caddyfile")
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(caddyBin, "run", "--config", cfgPath, "--adapter", "caddyfile")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	s := &deployServer{adminAddr: addr, caddyBin: caddyBin, httpClient: adminHTTPClient(addr)}
	next := "{\n\tadmin " + addr + "\n\tauto_https off\n}\n\nhttp://" + listen + " {\n\trespond \"second\"\n}\n"
	if err := s.caddyLoad(next); err != nil {
		t.Fatalf("load over the admin socket: %v", err)
	}
}

func TestAdminSocket(t *testing.T) {
	for addr, want := range map[string]string{
		"unix//tmp/a.sock":      "/tmp/a.sock",
		"unix//tmp/a.sock|0600": "/tmp/a.sock",
	} {
		if got, ok := adminSocket(addr); !ok || got != want {
			t.Errorf("adminSocket(%q) = %q, %v; want %q", addr, got, ok, want)
		}
	}
	if _, ok := adminSocket("localhost:2019"); ok {
		t.Error("localhost:2019 treated as a socket")
	}
}
