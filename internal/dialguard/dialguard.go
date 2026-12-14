// Package dialguard refuses connections from tenant-controlled clients to the
// gateway itself and its private network. The check runs on the address being
// connected to, after DNS, so a name that resolves somewhere else later still
// can't reach an internal address.
package dialguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"
)

// TestAllowLoopbackEnv lets tenant clients reach loopback ports other than the
// deploy server and admin API. Only tests set it, because their upstreams run
// on 127.0.0.1.
const TestAllowLoopbackEnv = "CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS"

// ErrBlocked is returned for a connection to an internal address.
var ErrBlocked = errors.New("connection to an internal address refused")

var internalPrefixes = mustPrefixes(
	"0.0.0.0/8", // "this network"; 0.0.0.0 reaches loopback
	"10.0.0.0/8",
	"100.64.0.0/10", // carrier-grade NAT, used inside some VPCs
	"127.0.0.0/8",
	"169.254.0.0/16", // link-local, including the metadata server
	"172.16.0.0/12",
	"192.0.0.0/24", // IETF protocol assignments
	"192.168.0.0/16",
	"198.18.0.0/15", // benchmarking, sometimes routed internally
	"224.0.0.0/4",
	"240.0.0.0/4",    // reserved, including broadcast
	"::/96",          // unspecified, loopback and IPv4-compatible
	"64:ff9b::/96",   // NAT64 can reach any IPv4 address
	"64:ff9b:1::/48", // local-use NAT64
	"2002::/16",      // 6to4 embeds an IPv4 address
	"2001::/32",      // Teredo embeds an IPv4 address
	"fc00::/7",       // unique local, including fd20:ce::254 (metadata)
	"fe80::/10",
	"ff00::/8",
)

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Internal reports whether a tenant must never connect to ip.
func Internal(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap().WithZone("")
	for _, p := range internalPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Guard decides which addresses tenant clients may connect to.
type Guard struct {
	// allowLoopback permits loopback addresses on ports other than reserved.
	allowLoopback bool
	reserved      map[uint16]bool
}

// FromEnv returns the guard for this process. It refuses the test switch on
// Cloud Run, like the deploy server does.
func FromEnv() (*Guard, error) {
	if os.Getenv(TestAllowLoopbackEnv) != "1" {
		return &Guard{}, nil
	}
	if os.Getenv("K_SERVICE") != "" {
		return nil, fmt.Errorf("%s is for tests and can't be set on Cloud Run", TestAllowLoopbackEnv)
	}
	g := &Guard{allowLoopback: true, reserved: map[uint16]bool{}}
	deploy := os.Getenv("DEPLOY_PORT")
	if deploy == "" {
		deploy = "9090"
	}
	g.reservePort(deploy)
	if _, p, err := net.SplitHostPort(os.Getenv("CADDY_ADMIN")); err == nil {
		g.reservePort(p)
	}
	return g, nil
}

// NewLoopbackGuard returns a guard that allows loopback except reserved ports.
func NewLoopbackGuard(reserved ...uint16) *Guard {
	g := &Guard{allowLoopback: true, reserved: map[uint16]bool{}}
	for _, p := range reserved {
		g.reserved[p] = true
	}
	return g
}

func (g *Guard) reservePort(s string) {
	if n, err := strconv.ParseUint(s, 10, 16); err == nil {
		g.reserved[uint16(n)] = true
	}
}

// Allowed reports whether a connection to ip and port is allowed.
func (g *Guard) Allowed(ip netip.Addr, port uint16) bool {
	ip = ip.Unmap()
	if g.allowLoopback && ip.IsLoopback() && !g.reserved[port] {
		return true
	}
	return !Internal(ip)
}

// Control is a net.Dialer Control hook. It runs for every address the dialer
// tries, after name resolution and before the connection is made.
func (g *Guard) Control(network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp4", "tcp6":
	default:
		return fmt.Errorf("%w: network %s", ErrBlocked, network)
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrBlocked, err)
	}
	if !g.Allowed(ap.Addr(), ap.Port()) {
		return ErrBlocked
	}
	return nil
}

// Dialer returns a dialer that only connects over TCP to allowed addresses.
func (g *Guard) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, Control: g.Control}
}

// DialContext dials like Dialer, refusing networks other than TCP up front so
// the error doesn't depend on the platform.
func (g *Guard) DialContext(d *net.Dialer) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		switch network {
		case "tcp", "tcp4", "tcp6":
		default:
			return nil, fmt.Errorf("%w: network %s", ErrBlocked, network)
		}
		return d.DialContext(ctx, network, address)
	}
}

// HTTPTransport returns a transport for outbound tenant requests (callouts,
// JWKS fetches). It ignores proxy environment variables, since a proxy would
// connect on the client's behalf to an address the guard never sees.
func (g *Guard) HTTPTransport() *http.Transport {
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           g.DialContext(g.Dialer(10 * time.Second)),
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
}
