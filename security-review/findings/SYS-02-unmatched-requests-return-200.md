# SYS-02: Requests no route handles get `200 OK` with an empty body, so routing failures look like success

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | Merged Caddyfile (merger, transpiler fallback routes) |
| Location | `internal/transpiler/merger.go:32-52`, `internal/transpiler/emitter_caddyfile.go:60-71`, `internal/transpiler/mapper.go:230-243` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | none needed; any failure mode below, or a tenant whose fragment removes routes |
| CWE | CWE-636 Not Failing Securely ('Failing Open') |
| Status | Fixed on security/fixes (404 inside each fragment and for unowned paths) |

## Summary
The merged site block has no terminal "not found" route. Caddy answers any request that no handler writes a response for with `200 OK` and an empty body. This covers unknown paths, and paths under a proxy's base path that none of its flows route. Every way the gateway can lose routes therefore turns into silent `200`s rather than errors: a bucket that lists empty, a fragment deleted by mistake or by `--prune`, a tenant fragment that closes the site block (SRV-01), or a sync that loads an older config.

## Details
`MergeFragments` emits the global block, then the site block with `/health`, `/deploy` and the fragments, and nothing after them (`merger.go:32-52`). The transpiler adds a fallback route to a proxy only when it has PostFlow request steps or no flows (`mapper.go:230-243`), so a proxy with conditional flows and no PostFlow ends with a subroute that may write nothing. TRN-08 covers the case where another tenant's route then picks the request up. This finding covers what happens when nobody does.

Cold start fails closed only when the bucket can't be read (`writeFallbackCaddyfile` returns 503). An empty listing, for example a wrong but readable `CONFIG_BUCKET`, produces a config with no routes and `200` for everything.

## Reproduction
Scratch integration test `review-SYS/itest/shadow_test.go`, one proxy at `/orders` with a single flow `GET /orders/list`:

```
GET /nothing-here      -> 200 ""
POST /orders/admin     -> 200 ""   (inside the proxy's base path, no flow matches)
GET /orders/list/..%2f..%2fadmin -> 200 ""
```

For an unknown base path Apigee returns `404` (`messaging.adaptors.http.flow.ApplicationNotFound`). For an unrouted path under a known base path, Apigee sends the request to the target; caddygee deliberately doesn't (`mapper.go:230-233`), but then returns neither a target response nor an error.

## Impact
No direct access is gained. Clients, webhooks and health monitors treat `200` as success, so a misrouted `POST` is reported as accepted and not retried, which loses data. Outages caused by config loss or a malicious fragment don't show up as error rates. Scanners also see every path as present, which hides real attack surface in logs.

## Recommendation
Append a final route after all fragments, inside the site block, that returns `404` with an Apigee-style fault body. It must be a `route` rather than `handle`, because Caddy orders `handle` before `route` and a catch-all `handle` would pre-empt every tenant. Also give each proxy's endpoint route a terminal `404` after its flows, so unrouted requests under a base path stop there instead of falling through (this also fixes TRN-08). Treat an empty fragment listing at cold start as suspicious when the bucket previously had fragments. Regression test: an integration test asserting that an unknown path, and an unrouted path under a deployed base path, both return `404`.
