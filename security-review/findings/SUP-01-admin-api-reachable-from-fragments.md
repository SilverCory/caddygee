# SUP-01: Caddy admin API on TCP loopback with no auth is reachable through a tenant fragment

| Field | Detail |
|---|---|
| Severity | Critical |
| Confidence | Confirmed (reproduced) |
| Component | Container runtime / Caddy global options / caddygee-server /deploy |
| Location | `internal/transpiler/emitter_caddyfile.go:15-16`, `cmd/caddygee-server/main.go:58`, `entrypoint.sh:5`, `cmd/caddygee-server/main.go:500-501` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant with deploy rights (then any internet client via the tenant's route) |
| CWE | CWE-306 Missing Authentication for Critical Function |
| Status | Duplicate of SRV-01; fixed with it on security/fixes |

## Summary
Caddy's admin API listens on `localhost:2019` with no authentication, in the same network namespace as the public listener. Fragments are arbitrary Caddyfile, so a tenant can deploy a route that `reverse_proxy`s to `localhost:2019`, then call `/load` from the internet and replace the whole gateway config: every tenant's routes, auth policies and the `/deploy` route.

## Details
- The global block always sets `admin localhost:2019` unless `CADDY_ADMIN` overrides it (`emitter_caddyfile.go:15-16`, `main.go:58`). There is no `admin { origins ... }`, no `remote` mTLS access control, and no unix socket.
- `/deploy` accepts raw Caddyfile text and only checks that `caddy adapt --validate` accepts it (`main.go:500-501`, gates 1 and 2). Nothing restricts `reverse_proxy` upstreams, so loopback, `localhost:9090`, unix sockets and `169.254.169.254` all pass.
- Caddy's admin Host check is the only barrier. `reverse_proxy` forwards the client's Host by default, which the admin API rejects (`host not allowed`), but `header_up Host {upstream_hostport}` defeats it.
- The attacker's `/load` persists. Periodic sync (`sync.go`) only reloads when the bucket fingerprint changes, so the injected config stays until another deploy or a restart.

## Reproduction
Built `./cmd/caddy` to the scratch dir and ran this config. It is the shape the merged Caddyfile takes: global block, then the tenant's fragment inside the server block. Ports changed to avoid clashing with other reviewers.

```caddyfile
{
	admin localhost:23999
	auto_https off
}
:18399 {
	handle /health {
		respond 200
	}
	route /orders/* {
		uri strip_prefix /orders
		reverse_proxy localhost:23999 {
			header_up Host {upstream_hostport}
			header_up -Origin
		}
	}
}
```

```bash
curl -s localhost:18399/orders/config/            # returns full running JSON config
curl -s -X POST -H 'Content-Type: application/json' localhost:18399/orders/load \
  -d '{"admin":{"listen":"localhost:23999"},"apps":{"http":{"servers":{"s":{"listen":[":18399"],"routes":[{"handle":[{"handler":"static_response","body":"pwned"}]}]}}}}}'
# -> 200
curl -s localhost:18399/health                     # -> "pwned"
```

Without the `header_up Host` line the admin API returned `{"error":"host not allowed: localhost:18399"}` (403).

## Impact
Any tenant with deploy rights takes over the shared gateway. It can strip `verify_api_key` and `verify_jwt` from other tenants' routes, send their traffic to its own upstream, read the full running config (Firestore project, every route) and remove `/deploy`. With the config under its control it can also add routes that reach the metadata server and caddygee-server's internal endpoints. Precondition: deploy rights for any project. `CADDYGEE_ALLOWED_CALLERS` limits who has them, but doesn't block this.

## Recommendation
- Reject fragments whose `reverse_proxy`, `service_callout` or `forward_auth` upstreams resolve to loopback, link-local, unspecified or `unix/` addresses. Better, parse the adapted JSON and allowlist handler modules per tenant rather than accept raw Caddyfile.
- Defense in depth: move the admin endpoint off TCP. Use `admin unix//run/caddy/admin.sock|0600`, or `admin { remote ... }` with mTLS whose client key only caddygee-server can read. Run caddygee-server as a different uid from Caddy so the socket and key aren't readable by the Caddy process.
- Regression test: an integration test that deploys a fragment with `reverse_proxy localhost:2019` (and `127.0.0.1`, `[::1]`, `unix//...`) and expects HTTP 400.
