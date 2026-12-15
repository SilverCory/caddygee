package apigeecompat

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
	"google.golang.org/api/idtoken"

	"caddygee/internal/idtokenbind"
)

func init() {
	caddy.RegisterModule(GoogleAuth{})
	httpcaddyfile.RegisterHandlerDirective("google_auth", parseGoogleAuthCaddyfile)
}

// GoogleAuth is the google_auth Caddy module, Apigee's
// <Authentication><GoogleIDToken> target config. It records the audience on
// the request; the guarded reverse_proxy transport (upstreamguard) adds
// "Bearer <token>" in Header when it sends the request, and only to the
// audience's own host over verified HTTPS. The token never appears on the
// request handlers see, so placeholders, later routes and copied headers
// can't read it.
//
// Tokens come from Application Default Credentials, are cached and refreshed
// by the token source, which is created on the first request: on a metadata
// server, creating it fetches a token, and validating a config must not need one.
type GoogleAuth struct {
	// Audience is the target URL audience for the ID token (typically the
	// Cloud Run service URL, e.g. "https://my-service-abc123-nw.a.run.app").
	Audience string `json:"audience"`

	// Header is the header the token is sent in: Authorization (the default)
	// or X-Serverless-Authorization, which leaves the client's Authorization
	// for the backend to read.
	Header string `json:"header,omitempty"`

	tokenSource oauth2.TokenSource
	binding     *idtokenbind.Binding
	logger      *zap.Logger
}

// CaddyModule returns the Caddy module metadata.
func (GoogleAuth) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.google_auth",
		New: func() caddy.Module { return new(GoogleAuth) },
	}
}

// Provision validates config and initialises the token source.
func (g *GoogleAuth) Provision(ctx caddy.Context) error {
	g.logger = ctx.Logger()
	if g.Audience == "" {
		return fmt.Errorf("google_auth: audience is required")
	}
	if err := idtokenbind.CheckNotReserved(g.Audience, os.Getenv("CADDYGEE_AUDIENCE")); err != nil {
		return fmt.Errorf("google_auth: %w", err)
	}
	g.tokenSource = &lazyTokenSource{audience: g.Audience, create: newIDTokenSource}
	b, err := idtokenbind.New(g.Audience, g.tokenSource, false)
	if err != nil {
		return fmt.Errorf("google_auth: %w", err)
	}
	if b, err = b.WithHeader(g.Header); err != nil {
		return fmt.Errorf("google_auth: %w", err)
	}
	g.binding = b
	return nil
}

// newIDTokenSource is replaced in tests.
var newIDTokenSource = func(ctx context.Context, audience string) (oauth2.TokenSource, error) {
	return idtoken.NewTokenSource(ctx, audience)
}

// lazyTokenSource creates its underlying token source on the first Token call.
// A failed creation is retried on the next call.
type lazyTokenSource struct {
	audience string
	create   func(context.Context, string) (oauth2.TokenSource, error)

	mu sync.Mutex
	ts oauth2.TokenSource
}

func (l *lazyTokenSource) Token() (*oauth2.Token, error) {
	l.mu.Lock()
	if l.ts == nil {
		ts, err := l.create(context.Background(), l.audience)
		if err != nil {
			l.mu.Unlock()
			return nil, fmt.Errorf("creating token source: %w", err)
		}
		l.ts = ts
	}
	ts := l.ts
	l.mu.Unlock()
	return ts.Token()
}

// ServeHTTP checks a token can be had, so a credentials failure is reported
// here, then binds the audience to the request for the transport.
func (g *GoogleAuth) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	tok, err := g.tokenSource.Token()
	if err != nil {
		return fmt.Errorf("google_auth: fetching ID token for %q: %w", g.Audience, err)
	}
	debugLog(r, g.logger, "google_auth: bound ID token to audience host",
		zap.String("audience", g.Audience),
		zap.Time("token_expiry", tok.Expiry),
	)
	return next.ServeHTTP(w, r.WithContext(idtokenbind.WithBinding(r.Context(), g.binding)))
}

func parseGoogleAuthCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var g GoogleAuth
	for h.Next() {
		args := h.RemainingArgs()
		if len(args) > 0 {
			g.Audience = args[0]
		}
		for h.NextBlock(0) {
			switch h.Val() {
			case "audience":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				g.Audience = h.Val()
			case "header":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				name, err := idtokenbind.AuthHeader(h.Val())
				if err != nil {
					return nil, h.Err(err.Error())
				}
				g.Header = name
			default:
				return nil, h.Errf("google_auth: unknown setting %q", h.Val())
			}
		}
	}
	return &g, nil
}

// Interface guards.
var (
	_ caddy.Module                = GoogleAuth{}
	_ caddy.Provisioner           = (*GoogleAuth)(nil)
	_ caddyhttp.MiddlewareHandler = (*GoogleAuth)(nil)
	_ caddyfile.Unmarshaler       = (*GoogleAuth)(nil)
)

// UnmarshalCaddyfile satisfies the interface.
func (g *GoogleAuth) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { return nil }
