package apigeecompat

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	slogschema "github.com/silvercory/slog-schema"
)

func init() {
	caddy.RegisterModule(AccessLog{})
	httpcaddyfile.RegisterHandlerDirective("access_log", parseAccessLogCaddyfile)
	// Each directive registered Before "tracing" lands just ahead of it, so this
	// one, registered first (files initialise in name order), runs before
	// reject_ambiguous_path and logs the requests it rejects.
	httpcaddyfile.RegisterDirectiveOrder("access_log", httpcaddyfile.Before, "tracing")
}

// AccessLog writes one line per request to stdout as JSON. It replaces
// Caddy's own access log, which records every request header and the full
// query string, and so every API key, bearer token and debug token clients
// send (SYS-01). Only the fields of accessLogEntry are logged: a credential
// can't reach the log unless a field is added for it.
type AccessLog struct {
	logger *slog.Logger
	out    io.Writer // stdout; replaced in tests
}

// accessLogEntry is the access log schema.
type accessLogEntry struct {
	Method    string        `slog:"method"`
	Host      string        `slog:"host"`
	Path      string        `slog:"path"`
	Proto     string        `slog:"proto"`
	Status    int           `slog:"status"`
	Size      int           `slog:"size"`
	Duration  time.Duration `slog:"duration"`
	RemoteIP  string        `slog:"remote_ip"`
	ClientIP  string        `slog:"client_ip,omitempty"`
	UserAgent string        `slog:"user_agent,omitempty"`
	Project   string        `slog:"project,omitempty"`
	Error     string        `slog:"error,omitempty"`
}

// CaddyModule returns the Caddy module metadata.
func (AccessLog) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.access_log",
		New: func() caddy.Module { return new(AccessLog) },
	}
}

// Provision sets up the JSON logger.
func (a *AccessLog) Provision(caddy.Context) error {
	if a.out == nil {
		a.out = os.Stdout
	}
	a.logger = slog.New(slog.NewJSONHandler(a.out, nil)).With("logger", "http.log.access")
	return nil
}

func (a *AccessLog) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	start := time.Now()
	entry := accessLogEntry{
		Method:    r.Method,
		Host:      r.Host,
		Path:      r.URL.Path,
		Proto:     r.Proto,
		UserAgent: r.UserAgent(),
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		entry.RemoteIP = host
	}

	rec := caddyhttp.NewResponseRecorder(w, nil, nil)
	err := next.ServeHTTP(rec, r)

	entry.Duration = time.Since(start)
	entry.Status = rec.Status()
	entry.Size = rec.Size()
	if err != nil {
		entry.Error = err.Error()
		var he caddyhttp.HandlerError
		switch {
		case errors.As(err, &he) && he.StatusCode != 0:
			entry.Status = he.StatusCode
		case entry.Status == 0:
			entry.Status = http.StatusInternalServerError
		}
	}
	if entry.Status == 0 {
		entry.Status = http.StatusOK
	}
	entry.ClientIP, _ = caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string)
	entry.Project = tenantProject(r)

	a.logger.LogAttrs(r.Context(), slog.LevelInfo, "handled request", slogschema.ToAttrs(entry)...)
	return err
}

func parseAccessLogCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	for h.Next() {
		if h.NextArg() {
			return nil, h.ArgErr()
		}
	}
	return new(AccessLog), nil
}

// Interface guards.
var (
	_ caddy.Provisioner           = (*AccessLog)(nil)
	_ caddyhttp.MiddlewareHandler = (*AccessLog)(nil)
	_ caddyfile.Unmarshaler       = (*AccessLog)(nil)
)

// UnmarshalCaddyfile satisfies caddyfile.Unmarshaler.
func (a *AccessLog) UnmarshalCaddyfile(*caddyfile.Dispenser) error { return nil }
