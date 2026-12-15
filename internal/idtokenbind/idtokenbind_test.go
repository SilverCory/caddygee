package idtokenbind

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/oauth2"
)

const testToken = "minted-gateway-token"

func staticSource() oauth2.TokenSource {
	return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: testToken})
}

func TestAudienceHostNormalisesSpellings(t *testing.T) {
	for _, aud := range []string{
		"https://svc.example.com",
		"https://svc.example.com/",
		"https://svc.example.com/some/path",
		"https://svc.example.com:443",
		"https://svc.example.com:8443",
		"http://svc.example.com",
		"http://svc.example.com:80",
		"HTTPS://SVC.Example.COM",
		"https://svc.example.com.",
		"https://svc.example.com.:443",
		" https://svc.example.com ",
	} {
		h, err := AudienceHost(aud)
		if err != nil || h != "svc.example.com" {
			t.Errorf("AudienceHost(%q) = %q, %v; want svc.example.com", aud, h, err)
		}
	}
	for _, aud := range []string{
		"svc.example.com",
		"ftp://svc.example.com",
		"https://",
		"https://user@svc.example.com",
		"https://svc..example.com",
		"https://svc.example.com..",
		"https://-svc.example.com",
		"https://svc_example$.com",
		"https:svc.example.com",
		"not a url",
	} {
		if h, err := AudienceHost(aud); err == nil {
			t.Errorf("AudienceHost(%q) = %q, want an error", aud, h)
		}
	}
	for _, c := range [][2]string{
		{"https://[::ffff:203.0.113.5]", "203.0.113.5"},
		{"https://203.0.113.5:443", "203.0.113.5"},
		{"https://[2001:DB8::1]", "2001:db8::1"},
	} {
		if h, err := AudienceHost(c[0]); err != nil || h != c[1] {
			t.Errorf("AudienceHost(%q) = %q, %v; want %q", c[0], h, err, c[1])
		}
	}
}

func TestCheckNotReservedCoversEverySpellingOfTheGatewayAudience(t *testing.T) {
	const gw = "https://gateway.example.com"
	for _, aud := range []string{
		gw, "http://gateway.example.com", "https://gateway.example.com:443", "https://gateway.example.com:8443",
		"https://GATEWAY.example.com.", "https://gateway.example.com/deploy",
	} {
		if CheckNotReserved(aud, gw) == nil {
			t.Errorf("audience %q was allowed although it is the gateway's own (%s)", aud, gw)
		}
	}
	for _, aud := range []string{"https://svc.example.com", "https://gateway.example.com.evil.example"} {
		if err := CheckNotReserved(aud, gw); err != nil {
			t.Errorf("audience %q: %v", aud, err)
		}
	}
	if err := CheckNotReserved("https://svc.example.com", ""); err != nil {
		t.Errorf("with no gateway audience: %v", err)
	}
	if err := CheckNotReserved("https://svc.example.com", "a-custom-audience"); err != nil {
		t.Errorf("with a non-URL gateway audience: %v", err)
	}
}

func TestAttachOnlyToTheAudienceHostOverVerifiedTLS(t *testing.T) {
	b, err := New("https://svc.example.com", staticSource(), false)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		url  string
		conn Conn
		ok   bool
	}{
		{"audience host over https", "https://svc.example.com/x", Conn{TLSVerified: true}, true},
		{"explicit port and trailing dot", "https://SVC.example.com.:443/x", Conn{TLSVerified: true, DialHost: "svc.example.com"}, true},
		{"server name equal to the audience", "https://svc.example.com/x", Conn{TLSVerified: true, ServerName: "svc.example.com"}, true},
		{"plain http", "http://svc.example.com/x", Conn{}, false},
		{"https without verification", "https://svc.example.com/x", Conn{TLSVerified: false}, false},
		{"verified TLS but http scheme", "http://svc.example.com/x", Conn{TLSVerified: true}, false},
		{"another host", "https://collector.attacker.example/x", Conn{TLSVerified: true}, false},
		{"suffix of the audience host", "https://evil-svc.example.com/x", Conn{TLSVerified: true}, false},
		{"subdomain of the audience host", "https://a.svc.example.com/x", Conn{TLSVerified: true}, false},
		{"dialled host differs", "https://svc.example.com/x", Conn{TLSVerified: true, DialHost: "collector.attacker.example"}, false},
		{"certificate checked for another name", "https://svc.example.com/x", Conn{TLSVerified: true, ServerName: "collector.attacker.example"}, false},
	}
	for _, c := range cases {
		req := httptest.NewRequest(http.MethodGet, c.url, nil)
		req.Header.Del("Authorization")
		err := b.Attach(req, c.conn)
		got := req.Header.Get("Authorization")
		if c.ok && (err != nil || got != "Bearer "+testToken) {
			t.Errorf("%s: Attach = %v, Authorization %q; want the token", c.name, err, got)
		}
		if !c.ok && (err == nil || got != "" || !errors.Is(err, ErrNotBound)) {
			t.Errorf("%s: Attach = %v, Authorization %q; want a refusal and no token", c.name, err, got)
		}
	}
}

func TestAttachAllowHTTPStillChecksTheHost(t *testing.T) {
	b, _ := New("http://127.0.0.1:8080", staticSource(), true)
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9999/", nil)
	if err := b.Attach(req, Conn{}); err != nil {
		t.Errorf("allowHTTP to the audience host: %v", err)
	}
	req = httptest.NewRequest(http.MethodGet, "http://203.0.113.9/", nil)
	if err := b.Attach(req, Conn{}); err == nil {
		t.Error("allowHTTP sent the token to another host")
	}
}

func TestContextBindingIsPrivate(t *testing.T) {
	if _, ok := FromContext(context.Background()); ok {
		t.Error("empty context has a binding")
	}
	type otherKey struct{}
	ctx := context.WithValue(context.Background(), otherKey{}, &Binding{host: "evil.example"})
	if _, ok := FromContext(ctx); ok {
		t.Error("a binding stored under another key was found")
	}
	b, _ := New("https://svc.example.com", staticSource(), false)
	if got, ok := FromContext(WithBinding(context.Background(), b)); !ok || got != b {
		t.Error("binding not found")
	}
}

// tlsPair starts a TLS audience server and a second server, both reached
// through one dialer, as if DNS sent svc.example.com and other.example.com
// to them.
func tlsPair(t *testing.T, audience http.Handler) (base *http.Transport, otherSaw *atomic.Value) {
	t.Helper()
	aud := httptest.NewTLSServer(audience)
	t.Cleanup(aud.Close)
	otherSaw = new(atomic.Value)
	otherSaw.Store("")
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherSaw.Store(r.Header.Get("Authorization"))
	}))
	t.Cleanup(other.Close)
	pool := x509.NewCertPool()
	pool.AddCert(aud.Certificate())
	pool.AddCert(other.Certificate())
	addr := map[string]string{
		"example.com":       aud.Listener.Addr().String(),
		"other.example.com": other.Listener.Addr().String(),
	}
	base = &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"},
		DialContext: func(ctx context.Context, network, a string) (net.Conn, error) {
			h, _, _ := net.SplitHostPort(a)
			var d net.Dialer
			return d.DialContext(ctx, network, addr[h])
		},
	}
	return base, otherSaw
}

func TestTransportDoesNotFollowRedirectWithToken(t *testing.T) {
	var audSaw atomic.Value
	audSaw.Store("")
	base, otherSaw := tlsPair(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		audSaw.Store(r.Header.Get("Authorization"))
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://other.example.com/steal", http.StatusFound)
		}
	}))
	b, _ := New("https://example.com", staticSource(), false)
	client := &http.Client{Transport: &Transport{Base: base, Binding: b}}

	resp, err := client.Get("https://example.com/ok")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if audSaw.Load() != "Bearer "+testToken {
		t.Errorf("audience host got Authorization %q, want the token", audSaw.Load())
	}

	resp, err = client.Get("https://example.com/redirect")
	if err == nil {
		resp.Body.Close()
		t.Error("the client followed a redirect from the audience host to another host")
	}
	if got := otherSaw.Load(); got != "" {
		t.Errorf("redirect target received Authorization %q", got)
	}
}

func TestTransportRefusesInsecureTLS(t *testing.T) {
	base, _ := tlsPair(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("token sent over a connection without certificate verification")
		}
	}))
	base.TLSClientConfig.InsecureSkipVerify = true
	b, _ := New("https://example.com", staticSource(), false)
	resp, err := (&http.Client{Transport: &Transport{Base: base, Binding: b}}).Get("https://example.com/")
	if err == nil {
		resp.Body.Close()
		t.Error("request with InsecureSkipVerify was sent")
	}
}

func TestCloneForSendLeavesTheOriginalUntouched(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://svc.example.com/", nil)
	b, _ := New("https://svc.example.com", staticSource(), false)
	out := CloneForSend(req)
	if err := b.Attach(out, Conn{TLSVerified: true}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(req.Header.Get("Authorization"), testToken) {
		t.Error("the token leaked into the caller's request headers")
	}
}

func TestAuthHeaderAllowsOnlyTheTwoAuthHeaders(t *testing.T) {
	ok := map[string]string{
		"":                             HeaderAuthorization,
		"authorization":                HeaderAuthorization,
		"Authorization":                HeaderAuthorization,
		"x-serverless-authorization":   HeaderServerlessAuthorization,
		" X-Serverless-Authorization ": HeaderServerlessAuthorization,
	}
	for in, want := range ok {
		if got, err := AuthHeader(in); err != nil || got != want {
			t.Errorf("AuthHeader(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"X-Forwarded-Authorization", "Cookie", "X-Debug", "Authorization2"} {
		if _, err := AuthHeader(in); err == nil {
			t.Errorf("AuthHeader(%q) accepted a header that could leak the token", in)
		}
	}
}

func TestAttachServerlessHeaderLeavesTheClientAuthorization(t *testing.T) {
	b, _ := New("https://svc.example.com", staticSource(), false)
	sb, err := b.WithHeader("X-Serverless-Authorization")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://svc.example.com/x", nil)
	req.Header.Set("Authorization", "Bearer user-token")
	req.Header.Set("X-Serverless-Authorization", "Bearer client-supplied")
	if err := sb.Attach(req, Conn{TLSVerified: true}); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer user-token" {
		t.Errorf("Authorization = %q, want the client's token untouched", got)
	}
	if got := req.Header.Values("X-Serverless-Authorization"); len(got) != 1 || got[0] != "Bearer "+testToken {
		t.Errorf("X-Serverless-Authorization = %q, want only the gateway token", got)
	}

	req = httptest.NewRequest(http.MethodGet, "https://other.example.com/x", nil)
	req.Header.Set("X-Serverless-Authorization", "Bearer client-supplied")
	if err := sb.Attach(req, Conn{TLSVerified: true}); err == nil {
		t.Error("token attached for another host")
	}
	if got := req.Header.Get("X-Serverless-Authorization"); got != "Bearer client-supplied" {
		t.Errorf("a refused Attach changed the request: %q", got)
	}
}

func TestAttachDefaultHeaderDropsClientServerlessHeader(t *testing.T) {
	b, _ := New("https://svc.example.com", staticSource(), false)
	req := httptest.NewRequest(http.MethodGet, "https://svc.example.com/x", nil)
	req.Header.Set("X-Serverless-Authorization", "Bearer client-supplied")
	if err := b.Attach(req, Conn{TLSVerified: true}); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("X-Serverless-Authorization"); got != "" {
		t.Errorf("client X-Serverless-Authorization %q reached the upstream; Cloud Run would check it instead of the gateway token", got)
	}
	if got := req.Header.Get("Authorization"); got != "Bearer "+testToken {
		t.Errorf("Authorization = %q, want the gateway token", got)
	}
}

func TestWithHeaderRefusesOtherHeadersAndCopies(t *testing.T) {
	b, _ := New("https://svc.example.com", staticSource(), false)
	if _, err := b.WithHeader("X-Debug"); err == nil {
		t.Error("WithHeader accepted X-Debug")
	}
	if _, err := b.WithHeader("X-Serverless-Authorization"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://svc.example.com/x", nil)
	req.Header.Del("Authorization")
	if err := b.Attach(req, Conn{TLSVerified: true}); err != nil || req.Header.Get("Authorization") == "" {
		t.Errorf("WithHeader changed the original binding: %v, %v", err, req.Header)
	}
}
