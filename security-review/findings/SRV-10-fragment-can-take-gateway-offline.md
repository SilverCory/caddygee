# SRV-10: One tenant fragment can take the whole gateway, including /deploy, offline or rewrite every tenant's errors

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server /deploy, fragment merge |
| Location | `internal/transpiler/merger.go:32-50`, `cmd/caddygee-server/main.go:273-304`, `cmd/caddygee-server/sync.go:61-94` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant with deploy rights (any Google service account by default, see SRV-03) |
| CWE | CWE-400 Uncontrolled Resource Consumption |
| Status | Fixed on security/fixes (fragment policy; admin API on a Unix socket) |

## Summary
Fragments are pasted into the one shared site block, so site-level directives in a tenant's fragment apply to the whole listener. `bind 127.0.0.2` or `tls internal` passes all three gates and makes the public listener unusable for every tenant, and `handle_errors` replaces every tenant's error responses. Because `/deploy` is served by the same listener, the attacker's fragment cannot be removed through `/deploy` afterwards; every instance loads it through sync and cold start, so recovery needs an operator to delete the object from the bucket.

## Details
`MergeFragments` writes each fragment between `<listen> {` and `}` (`merger.go:32-50`). Gate 1 and Gate 2 run `caddy adapt --validate`, which does not bind sockets, and Gate 3 (`/load`) succeeds because binding a loopback address or enabling TLS is a valid configuration. The site-level directives that change the whole server:

| Fragment | Effect on every tenant |
|---|---|
| `bind 127.0.0.2` | Listener moves off the container's public interface; all requests, including `/deploy` and `/health`, get connection refused |
| `tls internal` | Listener switches to HTTPS with an internal CA; Cloud Run's plain-HTTP requests get `400 Client sent an HTTP request to an HTTPS server` |
| `handle_errors { respond "..." 200 }` | Every handler error from every tenant (and a failed `/deploy` proxy) is answered by the attacker's handler, which can also echo request headers such as `Authorization` |

Sync (`sync.go:61-94`) loads the stored fragment on every instance, and cold start writes it into each new instance's Caddyfile, so the effect spreads to the whole service and survives restarts. Cloud Run health checks would fail on `bind`/`tls`, so new revisions and scale-out also fail.

## Reproduction
`integration/deploy_test.go`, `TestSecurity_SRV10_FragmentCannotTakeGatewayOffline` (`go test -tags integration ./integration/ -run TestSecurity_SRV10 -v`); before the fix each deploy below returned 200. `tenant-victim` deploys `route /orders/* { error "denied" 403 }`, then `tenant-evil` deploys one of the fragments above; each deploy returned 200. Observed through the Caddy listener:

| Fragment | `GET /orders/1` | `POST /deploy` |
|---|---|---|
| `bind 127.0.0.2` | `connect: connection refused` | unreachable |
| `tls internal` | `400 Client sent an HTTP request to an HTTPS server.` | same |
| `handle_errors` | `200 tenant-evil error page` (should be the victim's 403) | `200` from the attacker's handler |

A site-wide `request_body { max_size 1 }` was also tried; it did not stop `/deploy` or other tenants, so it is not included.

## Impact
Any tenant can cause a full, persistent outage of the shared gateway for all tenants, and lock every tenant (including itself) out of `/deploy`, so the fix needs direct bucket access. With `handle_errors` it can also replace other tenants' error responses, for example turning an authentication failure into a 200 page.

## Recommendation
- Same root fix as SRV-01: reject site-level directives (`bind`, `tls`, `handle_errors`, `log`, `skip_log`/`log_skip`, `encode`, and any top-level `}`) in fragments, or nest each fragment in a server-generated `handle <owned base path>* { ... }` where they are not allowed.
- Serve `/deploy` from a listener or service that tenant fragments never enter, so a broken gateway config can still be repaired through the normal path.
- Before persisting, check the loaded config still serves `/health` on the configured address (for example a request to `/health` after Gate 3), and roll back if not.

Regression test: `TestSecurity_SRV10_FragmentCannotTakeGatewayOffline`.
