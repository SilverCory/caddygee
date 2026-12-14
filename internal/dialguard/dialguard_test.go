package dialguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestInternal(t *testing.T) {
	internal := []string{
		"127.0.0.1", "127.255.0.1", "0.0.0.0", "0.1.2.3", "10.1.2.3", "100.64.0.1", "100.127.255.254",
		"169.254.169.254", "172.16.0.1", "172.31.255.255", "192.168.1.1", "192.0.0.170", "198.18.0.1",
		"224.0.0.1", "255.255.255.255", "240.0.0.1",
		"::", "::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::127.0.0.1", "64:ff9b::a9fe:a9fe",
		"2002:a9fe:a9fe::1", "2001:0:4136:e378::1", "fd20:ce::254", "fc00::1", "fe80::1", "ff02::1",
	}
	external := []string{"203.0.113.10", "8.8.8.8", "100.128.0.1", "172.32.0.1", "2001:db8::1", "2600:1900::1", "::ffff:8.8.8.8"}
	for _, s := range internal {
		if !Internal(netip.MustParseAddr(s)) {
			t.Errorf("%s is not treated as internal", s)
		}
	}
	for _, s := range external {
		if Internal(netip.MustParseAddr(s)) {
			t.Errorf("%s is treated as internal", s)
		}
	}
	if !Internal(netip.Addr{}) {
		t.Error("an invalid address is not treated as internal")
	}
}

func TestControl(t *testing.T) {
	g := &Guard{}
	for _, c := range []struct{ network, addr string }{
		{"tcp4", "127.0.0.1:80"}, {"tcp6", "[::1]:80"}, {"tcp4", "169.254.169.254:80"},
		{"udp4", "203.0.113.10:53"}, {"unix", "/tmp/x.sock"}, {"tcp4", "not-an-address"},
	} {
		if err := g.Control(c.network, c.addr, nil); !errors.Is(err, ErrBlocked) {
			t.Errorf("Control(%s, %s) = %v, want ErrBlocked", c.network, c.addr, err)
		}
	}
	if err := g.Control("tcp4", "203.0.113.10:443", nil); err != nil {
		t.Errorf("external address refused: %v", err)
	}
}

func TestLoopbackGuard(t *testing.T) {
	g := NewLoopbackGuard(9090)
	if err := g.Control("tcp4", "127.0.0.1:8080", nil); err != nil {
		t.Errorf("loopback test port refused: %v", err)
	}
	for _, a := range []string{"127.0.0.1:9090", "[::ffff:127.0.0.1]:9090", "169.254.169.254:80", "10.0.0.1:8080"} {
		network := "tcp4"
		if a[0] == '[' {
			network = "tcp6"
		}
		if g.Control(network, a, nil) == nil {
			t.Errorf("loopback guard allowed %s", a)
		}
	}
}

func TestFromEnv(t *testing.T) {
	t.Setenv(TestAllowLoopbackEnv, "")
	g, err := FromEnv()
	if err != nil || g.Allowed(netip.MustParseAddr("127.0.0.1"), 8080) {
		t.Errorf("without the test switch: guard %+v, err %v", g, err)
	}

	t.Setenv(TestAllowLoopbackEnv, "1")
	t.Setenv("DEPLOY_PORT", "9191")
	t.Setenv("CADDY_ADMIN", "localhost:2999")
	g, err = FromEnv()
	if err != nil {
		t.Fatal(err)
	}
	lo := netip.MustParseAddr("127.0.0.1")
	if !g.Allowed(lo, 8080) || g.Allowed(lo, 9191) || g.Allowed(lo, 2999) {
		t.Error("test switch must allow loopback except the deploy and admin ports")
	}

	t.Setenv("K_SERVICE", "caddygee")
	if _, err := FromEnv(); err == nil {
		t.Error("the test switch was accepted on Cloud Run")
	}
}

func TestDialRefusesNonTCPAndInternal(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dial := (&Guard{}).DialContext((&Guard{}).Dialer(0))
	for _, c := range []struct{ network, addr string }{{"tcp", l.Addr().String()}, {"unix", "/tmp/x.sock"}, {"udp", "203.0.113.10:53"}} {
		if conn, err := dial(context.Background(), c.network, c.addr); err == nil {
			conn.Close()
			t.Errorf("dial %s %s succeeded", c.network, c.addr)
		}
	}
}
