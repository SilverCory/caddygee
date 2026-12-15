// Package idtokenbind keeps the gateway's ID tokens away from tenant code.
// A policy that needs a token (google_auth) records a Binding in the request
// context instead of setting a header. The outbound transport adds the token
// when it sends the request, and only to the audience's own host over
// verified TLS, so no placeholder, later route or copied header can read it.
package idtokenbind

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/oauth2"
)

var hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?$`)

// NormalizeHost lower-cases a host name, drops one trailing dot and writes IP
// addresses in canonical form, so every spelling of a host compares equal.
func NormalizeHost(host string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if ip, err := netip.ParseAddr(h); err == nil {
		if ip.Zone() != "" {
			return "", fmt.Errorf("host %q has a zone", host)
		}
		return ip.Unmap().String(), nil
	}
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("host %q is not a valid host name", host)
	}
	for _, l := range strings.Split(h, ".") {
		if !hostLabel.MatchString(l) {
			return "", fmt.Errorf("host %q is not a valid host name", host)
		}
	}
	return h, nil
}

// AudienceHost returns the normalised host an http(s) audience URL names. A
// token is bound to that host whatever scheme or port the audience spells.
func AudienceHost(audience string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(audience))
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("audience %q must be an http(s) URL", audience)
	}
	h, err := NormalizeHost(u.Hostname())
	if err != nil {
		return "", fmt.Errorf("audience %q: %w", audience, err)
	}
	return h, nil
}

// Headers a token can be sent in. Cloud Run checks the caller's identity in
// X-Serverless-Authorization when it is present and passes Authorization
// through untouched, so a backend can still read the end user's token.
const (
	HeaderAuthorization           = "Authorization"
	HeaderServerlessAuthorization = "X-Serverless-Authorization"
)

// AuthHeader returns the canonical name of a header a token may be sent in,
// with "" meaning Authorization. Any other header could reach code that logs
// or forwards it.
func AuthHeader(name string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "authorization":
		return HeaderAuthorization, nil
	case "x-serverless-authorization":
		return HeaderServerlessAuthorization, nil
	}
	return "", fmt.Errorf("header %q can't carry an ID token; use %s or %s", name, HeaderAuthorization, HeaderServerlessAuthorization)
}

// Binding is a token source tied to the host of the audience it mints for.
type Binding struct {
	host      string
	header    string
	source    oauth2.TokenSource
	allowHTTP bool
}

// New binds source, which mints tokens for audience, to audience's host.
// allowHTTP also permits plain HTTP; only a fixed test token may use it.
func New(audience string, source oauth2.TokenSource, allowHTTP bool) (*Binding, error) {
	h, err := AudienceHost(audience)
	if err != nil {
		return nil, err
	}
	return &Binding{host: h, header: HeaderAuthorization, source: source, allowHTTP: allowHTTP}, nil
}

// WithHeader returns a copy of b that sends its token in header, which
// AuthHeader must accept.
func (b *Binding) WithHeader(header string) (*Binding, error) {
	h, err := AuthHeader(header)
	if err != nil {
		return nil, err
	}
	c := *b
	c.header = h
	return &c, nil
}

// Host is the normalised host the binding's tokens may be sent to.
func (b *Binding) Host() string { return b.host }

type ctxKey struct{}

// WithBinding returns ctx carrying b. The key is unexported, so nothing
// outside this package can read or replace it.
func WithBinding(ctx context.Context, b *Binding) context.Context {
	return context.WithValue(ctx, ctxKey{}, b)
}

// FromContext returns the binding a policy recorded for the request.
func FromContext(ctx context.Context) (*Binding, bool) {
	b, ok := ctx.Value(ctxKey{}).(*Binding)
	return b, ok && b != nil
}

// Conn describes the connection a request is about to be sent on.
type Conn struct {
	// DialHost is the host actually dialled, when it can differ from the URL.
	DialHost string
	// TLSVerified reports that the transport uses TLS and verifies the
	// server's certificate.
	TLSVerified bool
	// ServerName overrides the name the certificate is verified against.
	ServerName string
}

// ErrNotBound is wrapped by every refusal from Attach.
var ErrNotBound = errors.New("ID token not sent")

// Attach sets the binding's header on req, which must be the transport's own
// copy of the request, if it goes to the binding's host over verified HTTPS.
// Otherwise it returns an error and leaves req unchanged. A client's own
// X-Serverless-Authorization is always dropped: Cloud Run would check it in
// place of the gateway's token.
func (b *Binding) Attach(req *http.Request, c Conn) error {
	secure := req.URL.Scheme == "https" && c.TLSVerified
	if !secure && !(b.allowHTTP && req.URL.Scheme == "http") {
		return fmt.Errorf("%w: the request to %s does not use verified https", ErrNotBound, req.URL.Host)
	}
	hosts := []string{req.URL.Hostname()}
	for _, h := range []string{c.DialHost, c.ServerName} {
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	for _, h := range hosts {
		if n, err := NormalizeHost(h); err != nil || n != b.host {
			return fmt.Errorf("%w: %s is not the audience's host %s", ErrNotBound, req.URL.Host, b.host)
		}
	}
	tok, err := b.source.Token()
	if err != nil {
		return fmt.Errorf("fetching ID token for %s: %w", b.host, err)
	}
	req.Header.Del(HeaderServerlessAuthorization)
	req.Header.Set(b.header, "Bearer "+tok.AccessToken)
	return nil
}

// Transport adds the binding's token to requests Base sends to the bound
// host, and refuses any other request, including redirects to another host.
type Transport struct {
	Base    *http.Transport
	Binding *Binding
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	out := CloneForSend(req)
	tls := t.Base.TLSClientConfig
	if err := t.Binding.Attach(out, Conn{TLSVerified: tls == nil || !tls.InsecureSkipVerify}); err != nil {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, err
	}
	return t.Base.RoundTrip(out)
}

// CloneForSend copies req with its own header map, so a token set on the copy
// never shows up in the caller's request.
func CloneForSend(req *http.Request) *http.Request {
	out := new(http.Request)
	*out = *req
	out.Header = req.Header.Clone()
	if out.Header == nil {
		out.Header = http.Header{}
	}
	return out
}

// CheckNotReserved refuses an audience on the host of the gateway's own
// audience. A token for it would authenticate as the gateway to the gateway,
// where any tenant's route could read it.
func CheckNotReserved(audience, gatewayAudience string) error {
	if strings.TrimSpace(gatewayAudience) == "" {
		return nil
	}
	h, err := AudienceHost(audience)
	if err != nil {
		return err
	}
	if g, err := AudienceHost(gatewayAudience); err == nil && g == h {
		return fmt.Errorf("audience %q is the gateway's own and can't be used by a proxy", audience)
	}
	return nil
}
