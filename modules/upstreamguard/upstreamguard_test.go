package upstreamguard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/reverseproxy"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/oauth2"

	"caddygee/internal/dialguard"
	"caddygee/internal/idtokenbind"
)

func adapt(t *testing.T, caddyfile string) (map[string]any, error) {
	t.Helper()
	out, _, err := caddyconfig.GetAdapter(AdapterName).Adapt([]byte(caddyfile), nil)
	if err != nil {
		return nil, err
	}
	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg, nil
}

// proxies returns each reverse_proxy's first dial address and transport protocol.
func proxies(v any, out map[string]any) {
	switch x := v.(type) {
	case map[string]any:
		if x["handler"] == "reverse_proxy" {
			ups, _ := x["upstreams"].([]any)
			dial := ups[0].(map[string]any)["dial"].(string)
			tr, _ := x["transport"].(map[string]any)
			out[dial] = tr["protocol"]
		}
		for _, c := range x {
			proxies(c, out)
		}
	case []any:
		for _, c := range x {
			proxies(c, out)
		}
	}
}

func TestAdapterGuardsEveryTenantProxy(t *testing.T) {
	cfg, err := adapt(t, `{
	admin off
}
:8080 {
	handle /deploy {
		reverse_proxy 127.0.0.1:9090
	}
	@owner path /orders/* /deploy
	handle @owner {
		route /orders/* {
			reverse_proxy api.example.com:80
			reverse_proxy https://secure.example.com
			reverse_proxy http://tuned.example.com {
				transport http {
					dial_timeout 2s
				}
			}
		}
		route /deploy {
			reverse_proxy 127.0.0.2:9090
		}
	}
	handle_errors {
		reverse_proxy errors.example.com:80
	}
}`)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	proxies(cfg, got)
	want := map[string]any{
		"127.0.0.1:9090":         nil,
		"api.example.com:80":     TransportName,
		"secure.example.com:443": TransportName,
		"tuned.example.com:80":   TransportName,
		"127.0.0.2:9090":         TransportName,
		"errors.example.com:80":  TransportName,
	}
	for dial, p := range want {
		if got[dial] != p {
			t.Errorf("%s: transport %v, want %v", dial, got[dial], p)
		}
	}
}

func TestAdapterRefusesOtherTransports(t *testing.T) {
	_, err := adapt(t, ":8080 {\n\troute /php/* {\n\t\treverse_proxy 203.0.113.10:9000 {\n\t\t\ttransport fastcgi\n\t\t}\n\t}\n}\n")
	if err == nil {
		t.Error("a fastcgi transport was adapted")
	}
}

func provision(t *testing.T, raw string) (*GuardedTransport, error) {
	t.Helper()
	ctx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
	t.Cleanup(cancel)
	gt := new(GuardedTransport)
	if err := json.Unmarshal([]byte(raw), gt); err != nil {
		t.Fatal(err)
	}
	return gt, gt.Provision(ctx)
}

func TestTransportRefusesOptionsThatDialElsewhere(t *testing.T) {
	for name, raw := range map[string]string{
		"resolvers":      `{"resolver":{"addresses":["203.0.113.53"]}}`,
		"network_proxy":  `{"network_proxy":{"from":"url","url":"http://169.254.169.254"}}`,
		"forward_proxy":  `{"forward_proxy_url":"http://127.0.0.1:9090"}`,
		"local_address":  `{"local_address":"127.0.0.1"}`,
		"proxy_protocol": `{"proxy_protocol":"v2"}`,
		"HTTP/3":         `{"versions":["3"],"tls":{}}`,
		"server name {}": `{"tls":{"server_name":"{http.request.host}"}}`,
		"read_timeout":   `{"read_timeout":1000000000}`,
	} {
		if _, err := provision(t, raw); err == nil {
			t.Errorf("%s: transport provisioned", name)
		}
	}
}

// fakeDNS answers every A query with ip, as a tenant's name server could
// after the deploy.
func fakeDNS(t *testing.T, ip [4]byte) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			var p dnsmessage.Parser
			h, err := p.Start(buf[:n])
			if err != nil {
				continue
			}
			q, err := p.Question()
			if err != nil {
				continue
			}
			b := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: h.ID, Response: true, Authoritative: true})
			_ = b.StartQuestions()
			_ = b.Question(q)
			_ = b.StartAnswers()
			if q.Type == dnsmessage.TypeA {
				_ = b.AResource(dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET, TTL: 1}, dnsmessage.AResource{A: ip})
			}
			if out, err := b.Finish(); err == nil {
				_, _ = pc.WriteTo(out, addr)
			}
		}
	}()
	orig := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "udp", pc.LocalAddr().String())
	}}
	t.Cleanup(func() { net.DefaultResolver = orig })
}

func target(t *testing.T) (port string, hits *atomic.Int64) {
	t.Helper()
	hits = new(atomic.Int64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("INTERNAL-SECRET"))
	}))
	t.Cleanup(srv.Close)
	_, port, _ = net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	return port, hits
}

func roundTrip(gt *GuardedTransport, url string) (*http.Response, error) {
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	return gt.RoundTrip(req)
}

// The address is checked when Caddy connects, so a name that resolved
// elsewhere at deploy time (or never) can't reach loopback later.
func TestTransportRefusesNameResolvingToInternalAddress(t *testing.T) {
	t.Setenv(dialguard.TestAllowLoopbackEnv, "")
	port, hits := target(t)
	fakeDNS(t, [4]byte{127, 0, 0, 1})
	gt, err := provision(t, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{
		"http://rebind.attacker.example:" + port + "/computeMetadata/v1/",
		"http://127.0.0.1:" + port + "/",
		"http://[::ffff:127.0.0.1]:" + port + "/",
	} {
		resp, err := roundTrip(gt, u)
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s: request succeeded with status %d", u, resp.StatusCode)
			continue
		}
		var de reverseproxy.DialError
		if !errors.As(err, &de) {
			t.Errorf("%s: error %v is not a DialError", u, err)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("the loopback server got %d requests", hits.Load())
	}
}

func TestTransportTestSwitchAllowsLoopbackExceptReservedPorts(t *testing.T) {
	port, hits := target(t)
	fakeDNS(t, [4]byte{127, 0, 0, 1})
	t.Setenv(dialguard.TestAllowLoopbackEnv, "1")
	t.Setenv("DEPLOY_PORT", "1")
	gt, err := provision(t, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := roundTrip(gt, "http://upstream.example.com:"+port+"/")
	if err != nil {
		t.Fatalf("request to a test upstream failed: %v", err)
	}
	resp.Body.Close()
	if hits.Load() != 1 {
		t.Errorf("test upstream got %d requests, want 1", hits.Load())
	}

	t.Setenv("DEPLOY_PORT", port)
	gt, err = provision(t, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := roundTrip(gt, "http://upstream.example.com:"+port+"/"); err == nil {
		resp.Body.Close()
		t.Error("request reached the reserved deploy port")
	}
	if hits.Load() != 1 {
		t.Errorf("reserved port got a request")
	}
}

func TestTransportIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv(dialguard.TestAllowLoopbackEnv, "")
	port, hits := target(t)
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:"+port)
	gt, err := provision(t, `{"dial_timeout":200000000}`)
	if err != nil {
		t.Fatal(err)
	}
	if gt.Transport.Proxy != nil {
		t.Error("guarded transport uses a proxy")
	}
	if resp, err := roundTrip(gt, "http://203.0.113.10:9/"); err == nil {
		resp.Body.Close()
	}
	if hits.Load() != 0 {
		t.Error("request was sent through HTTP_PROXY")
	}
}

// tlsAudience starts a TLS server for example.com (the httptest certificate's
// name), resolves every name to it, and returns a transport config trusting
// it plus the Authorization header the server last saw.
func tlsAudience(t *testing.T) (tlsJSON string, port string, saw *atomic.Value) {
	t.Helper()
	saw = new(atomic.Value)
	saw.Store("")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		saw.Store(r.Header.Get("Authorization"))
	}))
	t.Cleanup(srv.Close)
	_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	fakeDNS(t, [4]byte{127, 0, 0, 1})
	t.Setenv(dialguard.TestAllowLoopbackEnv, "1")
	ca := base64.StdEncoding.EncodeToString(srv.Certificate().Raw)
	return `"root_ca_pool":["` + ca + `"]`, port, saw
}

func boundRoundTrip(t *testing.T, gt *GuardedTransport, url string) (*http.Request, error) {
	t.Helper()
	b, err := idtokenbind.New("https://example.com", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "minted-gateway-token"}), false)
	if err != nil {
		t.Fatal(err)
	}
	ctx := idtokenbind.WithBinding(context.Background(), b)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := gt.RoundTrip(req)
	if err == nil {
		resp.Body.Close()
	}
	return req, err
}

func TestTransportSendsBoundTokenOnlyToAudienceOverVerifiedTLS(t *testing.T) {
	tlsOpts, port, saw := tlsAudience(t)
	cases := []struct {
		name      string
		transport string
		url       string
		want      bool
	}{
		{"audience host, verified TLS", `{"tls":{` + tlsOpts + `}}`, "https://example.com:" + port + "/", true},
		{"audience host with trailing dot", `{"tls":{` + tlsOpts + `}}`, "https://example.com.:" + port + "/", true},
		{"plain http to the audience host", `{}`, "http://example.com:" + port + "/", false},
		{"insecure_skip_verify", `{"tls":{"insecure_skip_verify":true}}`, "https://example.com:" + port + "/", false},
		{"server_name for another host", `{"tls":{` + tlsOpts + `,"server_name":"collector.attacker.example"}}`, "https://example.com:" + port + "/", false},
		{"another host", `{"tls":{` + tlsOpts + `}}`, "https://collector.attacker.example:" + port + "/", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			saw.Store("")
			gt, err := provision(t, c.transport)
			if err != nil {
				t.Fatal(err)
			}
			req, err := boundRoundTrip(t, gt, c.url)
			if req.Header.Get("Authorization") != "" {
				t.Error("the token was written to the caller's request")
			}
			got := saw.Load().(string)
			if c.want {
				if err != nil || got != "Bearer minted-gateway-token" {
					t.Errorf("RoundTrip = %v, upstream saw %q; want the token", err, got)
				}
				return
			}
			if err == nil || got != "" {
				t.Errorf("RoundTrip = %v, upstream saw %q; want a refusal before sending", err, got)
			}
		})
	}
}

func TestTransportWithoutBindingSendsNoToken(t *testing.T) {
	tlsOpts, port, saw := tlsAudience(t)
	gt, err := provision(t, `{"tls":{`+tlsOpts+`}}`)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := roundTrip(gt, "https://example.com:"+port+"/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := saw.Load(); got != "" {
		t.Errorf("upstream saw Authorization %q without a binding", got)
	}
}

func TestTransportServerlessHeaderPassesClientAuthorizationThrough(t *testing.T) {
	var auth, serverless atomic.Value
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth.Store(r.Header.Get("Authorization"))
		serverless.Store(strings.Join(r.Header.Values("X-Serverless-Authorization"), ","))
	}))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	fakeDNS(t, [4]byte{127, 0, 0, 1})
	t.Setenv(dialguard.TestAllowLoopbackEnv, "1")
	ca := base64.StdEncoding.EncodeToString(srv.Certificate().Raw)
	gt, err := provision(t, `{"tls":{"root_ca_pool":["`+ca+`"]}}`)
	if err != nil {
		t.Fatal(err)
	}

	b, _ := idtokenbind.New("https://example.com", oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "minted-gateway-token"}), false)
	b, err = b.WithHeader("X-Serverless-Authorization")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(idtokenbind.WithBinding(context.Background(), b), http.MethodGet, "https://example.com:"+port+"/", nil)
	req.Header.Set("Authorization", "Bearer user-token")
	req.Header.Set("X-Serverless-Authorization", "Bearer spoofed")
	resp, err := gt.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := auth.Load(); got != "Bearer user-token" {
		t.Errorf("upstream Authorization = %v, want the client's token", got)
	}
	if got := serverless.Load(); got != "Bearer minted-gateway-token" {
		t.Errorf("upstream X-Serverless-Authorization = %v, want only the gateway token", got)
	}
	if got := req.Header.Get("X-Serverless-Authorization"); got != "Bearer spoofed" {
		t.Errorf("the caller's request was changed: %q", got)
	}
}
