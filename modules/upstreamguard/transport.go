// Package upstreamguard makes every tenant reverse_proxy connect through
// dialguard. The caddygee config adapter rewrites each reverse_proxy transport
// to GuardedTransport, so the address is checked when Caddy connects, whatever
// the tenant wrote.
package upstreamguard

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"

	"caddygee/internal/dialguard"
	"caddygee/internal/idtokenbind"
)

// TransportName is the transport protocol the adapter gives tenant proxies.
const TransportName = "caddygee_guarded"

func init() {
	caddy.RegisterModule(GuardedTransport{})
}

// GuardedTransport is Caddy's HTTP transport with its dialer replaced by one
// that refuses internal addresses. Options that would connect anywhere other
// than the upstream's own address are refused.
type GuardedTransport struct {
	reverseproxy.HTTPTransport
}

// CaddyModule returns the Caddy module information.
func (GuardedTransport) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.reverse_proxy.transport." + TransportName,
		New: func() caddy.Module { return new(GuardedTransport) },
	}
}

// Provision builds Caddy's transport, then swaps in the guarded dialer.
func (t *GuardedTransport) Provision(ctx caddy.Context) error {
	h := &t.HTTPTransport
	switch {
	case h.Resolver != nil:
		return fmt.Errorf("%s: resolvers are not allowed", TransportName)
	case h.LocalAddress != "":
		return fmt.Errorf("%s: local_address is not allowed", TransportName)
	case h.ProxyProtocol != "":
		return fmt.Errorf("%s: proxy_protocol is not allowed", TransportName)
	case h.ForwardProxyURL != "" || len(h.NetworkProxyRaw) != 0:
		return fmt.Errorf("%s: forward proxies are not allowed", TransportName)
	case h.ReadTimeout != 0 || h.WriteTimeout != 0:
		return fmt.Errorf("%s: read_timeout and write_timeout are not supported", TransportName)
	case slices.Contains(h.Versions, "3"):
		return fmt.Errorf("%s: HTTP/3 is not allowed", TransportName)
	case h.TLS != nil && strings.Contains(h.TLS.ServerName, "{"):
		return fmt.Errorf("%s: placeholders in the TLS server name are not allowed", TransportName)
	}
	guard, err := dialguard.FromEnv()
	if err != nil {
		return err
	}
	if err := h.Provision(ctx); err != nil {
		return err
	}
	rt := h.Transport
	if rt.DialTLSContext != nil || rt.DialTLS != nil || rt.Dial != nil {
		return fmt.Errorf("%s: transport has a dialer the guard can't wrap", TransportName)
	}
	d := guard.Dialer(time.Duration(h.DialTimeout))
	d.FallbackDelay = time.Duration(h.FallbackDelay)
	if h.KeepAlive != nil {
		d.KeepAlive = time.Duration(h.KeepAlive.ProbeInterval)
		d.KeepAliveConfig = net.KeepAliveConfig{
			Enable:   h.KeepAlive.ProbeInterval > 0,
			Interval: time.Duration(h.KeepAlive.ProbeInterval),
		}
	}
	dial := guard.DialContext(d)
	// A proxy from HTTP_PROXY would connect to the upstream on our behalf.
	rt.Proxy = nil
	rt.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if di, ok := reverseproxy.GetDialInfo(ctx); ok {
			network, address = di.Network, di.Address
		}
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, reverseproxy.NewDialError(err)
		}
		return conn, nil
	}
	return nil
}

// RoundTrip sends req. When a policy bound an ID token to the request
// (google_auth), the token is added to this transport's own copy of the
// request, and only if the connection goes to the audience's host over TLS
// with certificate verification. Any other request carrying a binding is
// refused, so the token can't reach another host or leave in plain text.
func (t *GuardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b, ok := idtokenbind.FromContext(req.Context())
	if !ok {
		return t.HTTPTransport.RoundTrip(req)
	}
	t.SetScheme(req)
	out := idtokenbind.CloneForSend(req)
	conn := idtokenbind.Conn{TLSVerified: t.verifiesTLS()}
	if di, ok := reverseproxy.GetDialInfo(req.Context()); ok {
		conn.DialHost = di.Host
		if di.Host == "" {
			conn.DialHost = di.Address
		}
	}
	if t.TLS != nil {
		conn.ServerName = t.TLS.ServerName
	}
	if err := b.Attach(out, conn); err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return t.HTTPTransport.RoundTrip(out)
}

func (t *GuardedTransport) verifiesTLS() bool {
	c := t.Transport.TLSClientConfig
	return t.TLS != nil && !t.TLS.InsecureSkipVerify && c != nil && !c.InsecureSkipVerify
}

var (
	_ caddy.Provisioner  = (*GuardedTransport)(nil)
	_ caddy.CleanerUpper = (*GuardedTransport)(nil)
	_ http.RoundTripper  = (*GuardedTransport)(nil)
)
