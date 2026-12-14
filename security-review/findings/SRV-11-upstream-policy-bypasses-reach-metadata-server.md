# SRV-11: The fragment upstream policy can be bypassed to reach the metadata server, loopback and the VPC

| Field | Detail |
|---|---|
| Severity | Critical |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server fragment policy |
| Location | `cmd/caddygee-server/fragment_policy.go:363-468` |
| Affects | release |
| Attacker | tenant with deploy rights |
| CWE | CWE-918 Server-Side Request Forgery |
| Status | Fixed on release (static allowlist of reverse_proxy, transport and upstream forms with no DNS; Caddy, service_callout and JWKS clients refuse internal addresses at connect time) |

## Summary
The SRV-01 fix limits where `reverse_proxy` may connect by checking `upstreams[].dial` and the `service_callout`/`jwks_uri` URLs against a denylist. Several other inputs choose the address Caddy actually connects to, and the denylist itself fails open. A tenant can send requests to the metadata server (`169.254.169.254`) with `Metadata-Flavor: Google` and no `X-Forwarded-For`, and read the gateway service account's access token. The same paths reach the deploy server on `127.0.0.1:9090` and private addresses in the VPC.

## Details
`upstreamPolicy.check` (`fragment_policy.go:428`) and `checkHandler` (`:363`) miss these:

| Bypass | Why it passes |
|---|---|
| `reverse_proxy tcp/169.254.169.254:80` (also `tcp4/`, `ip4/`, `udp/`) | Only `unix/` and `unix+h2c/` network prefixes are rejected. `net.SplitHostPort` gives host `tcp/169.254.169.254`, which isn't an IP, so it is looked up in DNS. The lookup fails and `check` returns nil (`:459-461`). Caddy dials `169.254.169.254:80` |
| `transport http { network_proxy url http://169.254.169.254 }` or `forward_proxy_url` | The transport is checked only for `protocol == "http"` (`:372`). Every request is sent to the proxy URL, which nothing checks |
| `health_upstream 169.254.169.254:80` with `health_uri` and `health_headers` | Active health checks dial their own address, which nothing checks. Every instance sends them on a timer |
| `transport http { resolvers <tenant DNS server> }` | The deploy-time lookup uses the gateway's resolver. Caddy resolves through the tenant's server at dial time, which can answer `169.254.169.254` |
| Any hostname that fails to resolve at deploy time | A lookup error (`:459-461`) accepts the upstream. A 3 s timeout counts as an error, so a tenant's name server only has to stay silent during the deploy |
| Ordinary hostnames (DNS rebinding) | The address is checked only at deploy time. Neither Caddy's dialer nor the modules check the address they connect to at request time |

`header_up -X-Forwarded-For` and `header_up Metadata-Flavor Google` pass the policy, so the request meets the metadata server's requirements.

## Reproduction
A scratch test (`security_srv2_test.go` during the review) deployed fragments through `handleDeploy`, ran the merged Caddyfile with the real Caddy binary, and sent requests. An `httptest` server on 127.0.0.1 stood in for the metadata server and the deploy server:

```
deploy mm-evil/tcp -> 200   route /tcp/* { reverse_proxy tcp/127.0.0.1:<port> { header_up -X-Forwarded-For; header_up Metadata-Flavor Google } }
deploy mm-evil/np  -> 200   route /np/*  { reverse_proxy http://203.0.113.10 { transport http { network_proxy url http://127.0.0.1:<port> } } }
deploy mm-evil/hc  -> 200   route /hc/*  { reverse_proxy 203.0.113.10:80 { health_upstream 127.0.0.1:<port> ... } }
GET /tcp/computeMetadata/v1/x -> 200 "INTERNAL-SECRET"
GET /np/foo                   -> 200 "INTERNAL-SECRET"
internal server saw: GET /computeMetadata/v1/hc MF=Google XFF="" (every 200ms)
                     GET /tcp/computeMetadata/v1/x MF=Google XFF=""
```
The `tcp/169.254.169.254:80` form was accepted by the policy as well. `TestSecurity_SRV11_DeployRejectsUpstreamPolicyBypasses` covers each row above.

## Impact
Any tenant can read `/computeMetadata/v1/instance/service-accounts/default/token` and act as the gateway's service account. That account can write the config bucket (every tenant's routes) and read and write Firestore (every tenant's keys, KVMs and quotas). The same routes reach the deploy server and the Caddy-adjacent loopback ports, and any private address in the VPC.

## Recommendation
Stop filtering addresses out of a config language that has many ways to name one. Allow only the fields the transpiler emits: `upstreams[].dial` as `host:port` with no network prefix, and a fixed `transport` (`protocol`, `tls` with verification on). Reject `health_checks`, `network_proxy`, `forward_proxy_url`, `resolvers`, `local_address` and any other key. Reject upstreams whose name doesn't resolve. Enforce the address at dial time too: use a `net.Dialer` `Control` hook in the Caddy binary (and in `service_callout`/JWKS clients) that refuses loopback, link-local, private, CGNAT (`100.64.0.0/10`) and unspecified addresses. Keep `TestSecurity_SRV11_*` and `FuzzSecurity_SRV2_UpstreamCheckRejectsInternalDial`.
