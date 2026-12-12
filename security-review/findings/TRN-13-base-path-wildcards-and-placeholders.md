# TRN-13: BasePath is emitted into Caddy `path` matchers unvalidated, so `*` and `{placeholders}` let one proxy match other tenants' paths

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | flow mapping, Caddyfile emitter |
| Location | `internal/transpiler/mapper.go:191-205` (fix/preflow-scope), `:221-223`, `:236`; `internal/transpiler/emitter_caddyfile.go:158-160`, `:526-528` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | bundle author or tenant; then any internet client chooses the route by header |
| CWE | CWE-74 Improper Neutralization of Special Elements in Output Used by a Downstream Component |
| Status | Fixed on release (base paths limited to unreserved characters, so no wildcard or placeholder reaches a matcher) |

## Summary
`<BasePath>` is only trimmed, then written as `path <base>` and `path <base>/*`. Caddy reads `*` in a path pattern as a wildcard, and expands `{...}` placeholders on every request. Some examples:
- `/orders*` matches `/orders-admin` and `/ordersfoo`.
- `*` matches everything.
- `/{http.request.header.x-route}` makes the client's `X-Route` header decide which base path the proxy claims.

`uri strip_prefix` expands the same placeholder. A bundle that looks like one proxy can take another tenant's traffic, with its credentials, whenever a client sends a header, so the takeover is invisible in normal tests. This differs from TRN-01 (no newline or quote is needed) and from SRV-02 (no hand-written fragment is needed).

## Details
- On fix/preflow-scope, `mapper.go:204`: `endpoint.Matcher = &condition.CaddyMatcher{Paths: []string{base, base + "/*"}}`. On master, flow paths are `base + p`.
- Caddy `MatchPath` runs `repl.ReplaceAll` on each pattern at request time, then applies wildcard rules (`modules/caddyhttp/matchers.go`, v2.11.7).
- Path literals from conditions (`proxy.pathsuffix = "/{...}"`) go the same way. The TRN-01 fuzz target also found that a space in such a literal splits it into two `path` arguments, such as `/etc/passwd` or `comment`.

## Reproduction
`internal/transpiler/security_trn_test.go`:
- `TestSecurity_TRN13_BasePathWildcardsAndPlaceholdersRejected`: `/orders*`, `*`, `/*`, `/{http.request.header.x-route}` and `/orders/{path.0}` are all emitted as live wildcard or placeholder matchers.
- `TestSecurity_TRN13_PlaceholderBasePathCannotCaptureOtherTenant`: a fragment with base `/{http.request.header.x-route}` is merged before a `/payments` tenant.
```text
GET /payments/x  (X-Route: payments, X-Api-Key: victim-key) -> 200 attacker saw GET /x
```
Without the header, the same request reaches the victim.

## Impact
One tenant can take over another tenant's base path for chosen requests, or for all of them, and receive their API keys and tokens. Because the takeover only happens when a header is present, it's hard to spot.

## Recommendation
Validate BasePath when the bundle is parsed: `^/[A-Za-z0-9._~-]+(/[A-Za-z0-9._~-]+)*$`, with no `*`, `{`, `}`, `%` or whitespace. Reject `/` and empty on a shared gateway (TRN-08). Escape or reject `*`, `{`, `}` and spaces in path literals from conditions. The server should also enforce per-project base-path ownership (SRV-02).
