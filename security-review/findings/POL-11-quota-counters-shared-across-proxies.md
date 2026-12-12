# POL-11: Quota counters are keyed only by identifier, so proxies and tenants share and exhaust each other's quotas

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced against the Firestore emulator) |
| Component | quota |
| Location | `modules/apigeecompat/quota.go:188-192`, `252-265`, `302-306` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client; tenant with deploy rights |
| CWE | CWE-694 Use of Multiple Resources with Duplicate Identifier |
| Status | Fixed on security/fixes (counters keyed by a hash of project, policy and identifier; collection not settable) |

## Summary
The Firestore document ID is `sanitize(identifier)_<window start>` in a collection shared by every proxy on the gateway. Nothing identifies the proxy, policy or tenant. All quotas without an identifier share `_global__<window>`, and quotas keyed on the same client ID across different proxies share one counter even with different limits. Traffic on one tenant's proxy uses up another tenant's quota.

## Details
```go
docID := fmt.Sprintf("%s_%d", sanitizeDocID(id), window.Unix())
```
- `sanitizeDocID` maps every non-`[A-Za-z0-9_-]` character to `_`, so `a.b`, `a/b` and `a_b` collide. Where the identifier is client-controlled (a header via `extract_vars`), a client can pick a value that collides with a victim's identifier and exhaust it.
- Identical intervals align windows (`now.Truncate`), so collisions are exact.
- `collection` is accepted from the fragment, so a tenant can also point its counters at another tenant's quota collection or any other collection (`quota.go:302-306`).

## Reproduction
Overlay test `TestPOC3_QuotaContention` against the emulator: proxy A (`allow 1000`, no identifier) served 5 requests; proxy B (`allow 5`, no identifier) then returned **429** on its first request. `sanitizeDocID("a.b") == sanitizeDocID("a/b") == sanitizeDocID("a_b") == "a_b"`.

## Impact
Cross-tenant denial of service against any proxy with a global or shared-identifier quota: send traffic to any cheap endpoint on the gateway that has a quota with the same identifier and interval.

## Recommendation
Include a stable policy scope in the key: tenant project, proxy base path and policy name (set by the transpiler/deploy server), and hash the identifier (`sha256`) instead of lossy sanitising. Ignore or pin `collection` in tenant fragments. Test: two quota handlers with different scopes and the same identifier keep separate counts; `a.b` and `a/b` keep separate counts.
