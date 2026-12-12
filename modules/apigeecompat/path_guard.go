package apigeecompat

import (
	"errors"
	"net/http"
	"path"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(RejectAmbiguousPath{})
	httpcaddyfile.RegisterHandlerDirective("reject_ambiguous_path", parseRejectAmbiguousPathCaddyfile)
	// First in the chain, so no matcher, rewrite or tenant route sees an
	// ambiguous path.
	httpcaddyfile.RegisterDirectiveOrder("reject_ambiguous_path", httpcaddyfile.Before, "tracing")
}

// RejectAmbiguousPath answers 400 to any request whose path can be read in
// more than one way. Caddy's path matcher decodes and cleans the path, while
// strip_prefix, verify_api_key and upstreams see the raw or decoded-only form;
// refusing these requests keeps all of them on the same path.
type RejectAmbiguousPath struct{}

// CaddyModule returns the Caddy module metadata.
func (RejectAmbiguousPath) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.reject_ambiguous_path",
		New: func() caddy.Module { return new(RejectAmbiguousPath) },
	}
}

// ServeHTTP rejects ambiguous paths and passes everything else on unchanged.
func (RejectAmbiguousPath) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	if err := ambiguousPath(r); err != nil {
		w.Header().Set("Connection", "close")
		return caddyhttp.Error(http.StatusBadRequest, err)
	}
	return next.ServeHTTP(w, r)
}

// ambiguousPath reports why r's path is ambiguous, or nil if it isn't.
func ambiguousPath(r *http.Request) error {
	raw := strings.ToLower(rawRequestPath(r))
	for _, enc := range []string{"%2f", "%5c", "%2e"} {
		if strings.Contains(raw, enc) {
			return errors.New("encoded slash, backslash or dot in path")
		}
	}
	p := r.URL.Path
	if !strings.HasPrefix(p, "/") {
		return errors.New("path must start with /")
	}
	for i := 0; i < len(p); i++ {
		if c := p[i]; c == '\\' || c < 0x20 || c == 0x7f {
			return errors.New("backslash or control character in path")
		}
	}
	if cleanKeepTrailingSlash(p) != p {
		return errors.New("path contains empty, . or .. segments")
	}
	return nil
}

// rawRequestPath is the path as the client sent it, still percent-encoded.
// r.URL.EscapedPath can't be used: it re-encodes the decoded path whenever
// the raw form has a character Go considers invalid, and loses %2f.
func rawRequestPath(r *http.Request) string {
	raw := r.RequestURI
	if raw == "" {
		return r.URL.EscapedPath()
	}
	if !strings.HasPrefix(raw, "/") {
		// absolute-form: scheme://authority/path
		if i := strings.Index(raw, "://"); i >= 0 {
			rest := raw[i+3:]
			if j := strings.IndexAny(rest, "/?#"); j >= 0 {
				raw = rest[j:]
			} else {
				raw = ""
			}
		}
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	return raw
}

func cleanKeepTrailingSlash(p string) string {
	c := path.Clean(p)
	if c != "/" && strings.HasSuffix(p, "/") {
		c += "/"
	}
	return c
}

func parseRejectAmbiguousPathCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var m RejectAmbiguousPath
	return m, m.UnmarshalCaddyfile(h.Dispenser)
}

var (
	_ caddyhttp.MiddlewareHandler = RejectAmbiguousPath{}
	_ caddyfile.Unmarshaler       = (*RejectAmbiguousPath)(nil)
)

// UnmarshalCaddyfile accepts only the bare directive.
func (*RejectAmbiguousPath) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	d.Next()
	if d.NextArg() {
		return d.ArgErr()
	}
	if d.NextBlock(0) {
		return d.Err("reject_ambiguous_path takes no options")
	}
	return nil
}
