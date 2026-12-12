package main

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"
)

// defaultAdminAddr puts Caddy's admin API on a Unix socket. On TCP loopback,
// anything that can make the gateway send a request to localhost, such as a
// proxy route or a callout, can rewrite the running config.
const defaultAdminAddr = "unix//tmp/caddygee-admin.sock"

// adminSocket returns the socket path when addr is a Caddy unix network
// address such as unix//path/admin.sock or unix//path/admin.sock|0600.
func adminSocket(addr string) (string, bool) {
	if !strings.HasPrefix(addr, "unix/") {
		return "", false
	}
	path := strings.TrimPrefix(addr, "unix/")
	if i := strings.IndexByte(path, '|'); i >= 0 {
		path = path[:i]
	}
	return path, true
}

// adminURL is the base URL for admin API requests. Over a Unix socket Caddy
// accepts only an empty or loopback Host, so 127.0.0.1 is used.
func adminURL(addr string) string {
	if _, ok := adminSocket(addr); ok {
		return "http://127.0.0.1"
	}
	return "http://" + addr
}

func adminHTTPClient(addr string) *http.Client {
	c := &http.Client{Timeout: 30 * time.Second}
	if path, ok := adminSocket(addr); ok {
		c.Transport = &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", path)
			},
		}
	}
	return c
}
