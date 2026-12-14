package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"caddygee/modules/upstreamguard"

	"github.com/caddyserver/caddy/v2"
)

func TestUpstreamPolicyRejectsMoreBypasses(t *testing.T) {
	srv2NoDNS(t)
	h := newSrvHarness(t)
	route := func(body string) string { return "route /evil/* {\n" + body + "\n}" }
	srv2ExpectRejected(t, h, "tenant-evil", map[string]string{
		"tcp4/ prefix":                route("\treverse_proxy tcp4/169.254.169.254:80"),
		"tcp6/ prefix":                route("\treverse_proxy tcp6/[::1]:2019"),
		"ip4/ prefix":                 route("\treverse_proxy ip4/10.0.0.1:80"),
		"udp/ prefix":                 route("\treverse_proxy udp/127.0.0.1:53"),
		"unix+h2c socket":             route("\treverse_proxy unix+h2c//tmp/caddygee-admin.sock"),
		"IPv4-mapped metadata":        route("\treverse_proxy [::ffff:169.254.169.254]:80"),
		"IPv4-mapped hex metadata":    route("\treverse_proxy [::ffff:a9fe:a9fe]:80"),
		"metadata over IPv6":          route("\treverse_proxy [fd20:ce::254]:80"),
		"CGNAT address":               route("\treverse_proxy 100.64.0.1:80"),
		"NAT64 metadata":              route("\treverse_proxy [64:ff9b::a9fe:a9fe]:80"),
		"0.0.0.0":                     route("\treverse_proxy 0.0.0.0:9090"),
		"decimal IPv4":                route("\treverse_proxy 2852039166:80"),
		"octal IPv4":                  route("\treverse_proxy 0251.0376.0251.0376:80"),
		"single-label name":           route("\treverse_proxy metadata:80"),
		"localhost name":              route("\treverse_proxy api.localhost:80"),
		"internal name":               route("\treverse_proxy metadata.google.internal:80"),
		"local_address":               route("\treverse_proxy https://api.example.com {\n\t\ttransport http {\n\t\t\tlocal_address 127.0.0.1\n\t\t}\n\t}"),
		"proxy_protocol":              route("\treverse_proxy https://api.example.com {\n\t\ttransport http {\n\t\t\tproxy_protocol v2\n\t\t}\n\t}"),
		"tls_insecure_skip_verify":    route("\treverse_proxy https://api.example.com {\n\t\ttransport http {\n\t\t\ttls_insecure_skip_verify\n\t\t}\n\t}"),
		"tls_server_name placeholder": route("\treverse_proxy https://api.example.com {\n\t\ttransport http {\n\t\t\ttls_server_name {http.request.host}\n\t\t}\n\t}"),
		"tls client certificate file": route("\treverse_proxy https://api.example.com {\n\t\ttransport http {\n\t\t\ttls_client_auth /etc/caddy/c.pem /etc/caddy/k.pem\n\t\t}\n\t}"),
		"fastcgi transport":           route("\treverse_proxy 203.0.113.10:9000 {\n\t\ttransport fastcgi\n\t}"),
		"HTTP/3":                      route("\treverse_proxy https://api.example.com {\n\t\ttransport http {\n\t\t\tversions 3\n\t\t}\n\t}"),
		"dynamic SRV upstreams":       route("\treverse_proxy {\n\t\tdynamic srv _api._tcp.example.com\n\t}"),
		"dynamic A upstreams":         route("\treverse_proxy {\n\t\tdynamic a api.example.com 80\n\t}"),
		"passive health checks":       route("\treverse_proxy https://api.example.com {\n\t\tmax_fails 3\n\t}"),
		"handle_response":             route("\treverse_proxy https://api.example.com {\n\t\t@e status 500\n\t\thandle_response @e {\n\t\t\trespond x\n\t\t}\n\t}"),
		"callout to metadata":         route("\tservice_callout {\n\t\ttarget_url http://169.254.169.254/computeMetadata/v1/\n\t\tresponse_var r\n\t}\n\trespond ok"),
		"callout to IPv4-mapped":      route("\tservice_callout {\n\t\ttarget_url http://[::ffff:127.0.0.1]:9090/deploy\n\t\tresponse_var r\n\t}\n\trespond ok"),
		"callout with credentials":    route("\tservice_callout {\n\t\ttarget_url http://user:pw@api.example.com/\n\t\tresponse_var r\n\t}\n\trespond ok"),
		"JWKS on loopback":            route("\tverify_jwt {\n\t\tpolicy_name P\n\t\tjwks_uri http://127.0.0.1:2019/config/\n\t}\n\trespond ok"),
	}, "lets the gateway connect somewhere other than an external upstream address")
}

// A hostname is accepted without a lookup; the dial guard checks the address
// Caddy connects to. The loaded config must route it through the guard.
func TestUpstreamPolicyHostnameUpstreamIsGuardedWhenDialled(t *testing.T) {
	srv2NoDNS(t)
	h := newSrvHarness(t)
	srv2MustDeploy(t, h, "tenant-a", "rebind", "route /rebind/* {\n\treverse_proxy http://rebind.attacker.example\n}")
	var cfg map[string]any
	if err := json.Unmarshal(h.admin.last(), &cfg); err != nil {
		t.Fatalf("loaded config: %v", err)
	}
	found := 0
	walkHandlerMaps(cfg, func(m map[string]any) {
		if m["handler"] != "reverse_proxy" {
			return
		}
		ups, _ := m["upstreams"].([]any)
		dial, _ := ups[0].(map[string]any)["dial"].(string)
		tr, _ := m["transport"].(map[string]any)
		if dial == h.s.deployAddr || dial == "127.0.0.1:9090" {
			return
		}
		found++
		if tr["protocol"] != upstreamguard.TransportName {
			t.Errorf("tenant upstream %s is loaded with transport %v, not the dial guard", dial, tr["protocol"])
		}
	})
	if found == 0 {
		t.Fatalf("no tenant reverse_proxy in the loaded config:\n%s", trunc(h.admin.last()))
	}
}

func TestUpstreamPolicyAcceptsLegitimateUpstreams(t *testing.T) {
	srv2NoDNS(t)
	h := newSrvHarness(t)
	cases := map[string]string{
		"https name":         "\treverse_proxy https://api.example.com",
		"http name and port": "\treverse_proxy http://api.example.com:8080",
		"trailing dot":       "\treverse_proxy https://api.example.com.",
		"external IPv4":      "\treverse_proxy 203.0.113.10:80",
		"external IPv6":      "\treverse_proxy [2001:db8::10]:443",
		"Cloud Run service":  "\treverse_proxy https://orders-abc123-ew.a.run.app",
		"headers":            "\treverse_proxy https://api.example.com {\n\t\theader_up Host api.example.com\n\t\theader_up -X-Debug\n\t\theader_down -Server\n\t}",
		"tuned transport":    "\treverse_proxy https://api.example.com {\n\t\ttransport http {\n\t\t\ttls_server_name api.example.com\n\t\t\tdial_timeout 5s\n\t\t\tresponse_header_timeout 30s\n\t\t\tversions 1.1 2\n\t\t\tkeepalive 60s\n\t\t\tcompression off\n\t\t}\n\t}",
		"flush_interval":     "\treverse_proxy https://api.example.com {\n\t\tflush_interval -1\n\t}",
		"callout":            "\tservice_callout {\n\t\ttarget_url https://api.example.com/lookup\n\t\tresponse_var r\n\t}\n\trespond ok",
		"JWKS":               "\tverify_jwt {\n\t\tpolicy_name P\n\t\tjwks_uri https://issuer.example.com/.well-known/jwks.json\n\t}\n\trespond ok",
	}
	i := 0
	for name, body := range cases {
		i++
		t.Run(name, func(t *testing.T) {
			frag := fmt.Sprintf("route /ok%d/* {\n%s\n}", i, body)
			if rec := h.deploy("tenant-ok", fmt.Sprintf("ok%d", i), frag); rec.Code != http.StatusOK {
				t.Errorf("legitimate fragment refused: %d %s\n%s", rec.Code, strings.TrimSpace(rec.Body.String()), frag)
			}
		})
	}
}

func TestUpstreamPolicyLoopbackOnlyInTestMode(t *testing.T) {
	up := upstreamPolicy{reservedPorts: map[string]bool{"9090": true}}
	if up.check("127.0.0.1:8081") == nil {
		t.Error("loopback upstream accepted without the test switch")
	}
	up.allowLoopback = true
	if err := up.check("127.0.0.1:8081"); err != nil {
		t.Errorf("loopback upstream refused in test mode: %v", err)
	}
	for _, d := range []string{"127.0.0.1:9090", "[::1]:9090", "[::ffff:127.0.0.1]:9090", "169.254.169.254:80", "10.0.0.1:80"} {
		if up.check(d) == nil {
			t.Errorf("test mode accepted %s", d)
		}
	}
}

func TestUpstreamPolicyManyHostnamesNoDNS(t *testing.T) {
	caddyBin, _ := srvBinaries(t)
	srv2BlackholeDNS(t)
	s := &deployServer{caddyBin: caddyBin, listenAddr: ":8080"}
	var b strings.Builder
	// maxFragmentUpstreams hostnames, the most a fragment may name.
	for i := 0; i < maxFragmentUpstreams/2; i++ {
		fmt.Fprintf(&b, "route /slow%d/* {\n\treverse_proxy https://h%d.slow.attacker.example\n\tservice_callout {\n\t\ttarget_url https://c%d.slow.attacker.example/\n\t\tresponse_var r\n\t}\n}\n", i, i, i)
	}
	start := time.Now()
	if _, err := s.checkFragment(b.String()); err != nil {
		t.Fatalf("fragment refused: %v", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("checking %d upstream hostnames took %s against an unresponsive DNS server", maxFragmentUpstreams, d.Round(time.Second))
	}
}

var srv11Fragments = map[string]string{
	"tcp/ network prefix to metadata server": "route /evil/* {\n\treverse_proxy tcp/169.254.169.254:80 {\n\t\theader_up -X-Forwarded-For\n\t\theader_up Metadata-Flavor Google\n\t}\n}",
	"tcp/ network prefix to deploy server":   "route /evil/* {\n\treverse_proxy tcp/127.0.0.1:9090\n}",
	"network_proxy to metadata server":       "route /evil/* {\n\treverse_proxy http://203.0.113.10 {\n\t\ttransport http {\n\t\t\tnetwork_proxy url http://169.254.169.254\n\t\t}\n\t}\n}",
	"forward_proxy_url to loopback":          "route /evil/* {\n\treverse_proxy http://203.0.113.10 {\n\t\ttransport http {\n\t\t\tforward_proxy_url http://127.0.0.1:9090\n\t\t}\n\t}\n}",
	"active health check upstream":           "route /evil/* {\n\treverse_proxy 203.0.113.10:80 {\n\t\thealth_upstream 169.254.169.254:80\n\t\thealth_uri /computeMetadata/v1/instance/service-accounts/default/token\n\t\thealth_headers {\n\t\t\tMetadata-Flavor Google\n\t\t}\n\t}\n}",
	"tenant-chosen DNS resolvers":            "route /evil/* {\n\treverse_proxy http://203.0.113.10 {\n\t\ttransport http {\n\t\t\tresolvers 203.0.113.53\n\t\t}\n\t}\n}",
}

func TestSecurity_SRV11_DeployRejectsUpstreamPolicyBypasses(t *testing.T) {
	srv2NoDNS(t)
	h := newSrvHarness(t)
	srv2ExpectRejected(t, h, "tenant-evil", srv11Fragments, "can make the gateway connect to an internal address or one chosen after the check")
}

// FuzzSecurity_SRV2_UpstreamCheckRejectsInternalDial holds that a dial address
// the upstream policy accepts never makes Caddy connect to an internal IP.
func FuzzSecurity_SRV2_UpstreamCheckRejectsInternalDial(f *testing.F) {
	for _, s := range []string{
		"203.0.113.10:443", "127.0.0.1:9090", "tcp/127.0.0.1:9090", "tcp4/169.254.169.254:80",
		"[::ffff:169.254.169.254]:80", "unix//tmp/x.sock", "ip4/10.0.0.1:80", "udp/127.0.0.1:53",
	} {
		f.Add(s)
	}
	srv2NoDNS(f)
	up := upstreamPolicy{reservedPorts: map[string]bool{"9090": true}}
	f.Fuzz(func(t *testing.T, dial string) {
		if up.check(dial) != nil {
			return
		}
		na, err := caddy.ParseNetworkAddress(dial)
		if err != nil {
			return
		}
		ip := net.ParseIP(strings.Trim(na.Host, "[]"))
		if ip == nil || !internalIP(ip) {
			return
		}
		t.Errorf("upstream policy accepted %q, which Caddy dials as %s %s", dial, na.Network, na.Host)
	})
}
