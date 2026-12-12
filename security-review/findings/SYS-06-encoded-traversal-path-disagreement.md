# SYS-06: An encoded `..%2f` routes by the cleaned path while `verify_api_key` and `strip_prefix` use the raw one, so another proxy's key is accepted

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | Caddy `path` matcher vs `verify_api_key` and `uri strip_prefix` in transpiled routes |
| Location | `modules/apigeecompat/verify_api_key.go` (`findMatchingProduct(..., r.URL.Path)`), `internal/transpiler/mapper.go:199-224` (endpoint matcher and `strip_prefix`) |
| Affects | master, fix/preflow-scope (key bypass); #10 only for routes whose `verify_api_key` has no `base_path` (see AUTH-02), and for the unstripped upstream path |
| Attacker | holder of any valid API key for any proxy on the gateway; unauthenticated internet client for the path disagreement |
| CWE | CWE-22 Improper Limitation of a Pathname; CWE-863 Incorrect Authorization |
| Status | Fixed on release (the gateway answers 400 to encoded slashes, backslashes, dots and dot or empty segments before any route runs) |

## Summary
Caddy's `path` matcher decodes the request path and resolves dot segments before matching, so `/orders/..%2fpayments/charge` matches tenant B's `/payments/charge` route. Inside that route, `verify_api_key` checks products against `r.URL.Path`, which Go has decoded but not cleaned: `/orders/../payments/charge`. A key whose product covers `/orders` (tenant A's) passes, because that string starts with `/orders`. B's `uri strip_prefix /payments` doesn't match the raw path either, so B's upstream gets `/orders/..%2fpayments/charge` unstripped. This is a variant of K-2 that needs no rewrite in the route: the client supplies the confusing path itself.

## Details
Three components read three different paths for the same request:

| Component | Path it sees for `POST /orders/..%2fpayments/charge` |
|---|---|
| Caddy `path` matcher (routing, flow selection) | `/payments/charge` (unescaped, then `path.Clean`) |
| `verify_api_key` product check (master) | `/orders/../payments/charge` (`r.URL.Path`: unescaped, not cleaned) |
| `uri strip_prefix /payments` and `reverse_proxy` | `/orders/..%2fpayments/charge` (raw, prefix doesn't match, so nothing is stripped) |

#10 checks products against the policy's `base_path` instead of the request path, which fixes the key bypass for transpiled routes that carry `base_path`. Routes without it, including hand-written fragments and the subroute case in AUTH-02, still use `r.URL.Path`. The unstripped, traversal-bearing path reaching the upstream isn't addressed by #10.

## Reproduction
Rows in `TestSecurity_SYS04_MultiTenantClientAttacks` (`integration/security_sys_test.go`), with tenants A (`/orders`), B (`/payments`, `POST /charge` needs a key) and keys seeded in the Firestore emulator:

```
A key traversing into B (POST /orders/..%2fpayments/charge, X-Api-Key: <A's key>):
  request reached tenant B's upstream as "/orders/..%2fpayments/charge"; allowed: [] (status 200)

encoded traversal from A into B unstripped (GET /orders/..%2fpayments/status):
  tenant B's upstream received "/orders/..%2fpayments/status", which contains "/orders"
```

The same request with B's real path and A's key (`A key on B`) is correctly rejected, so the bypass comes from the encoding alone.

## Impact
On master, any consumer of any proxy can call every other tenant's key-protected route by prefixing the path with their own base path and `..%2f`. A tenant can mint such a key for its own proxy. Separately, every upstream can receive raw paths containing `..%2f` and another tenant's base path. Backends that decode `%2F` and resolve paths differently from Caddy may then serve a resource other than the one the gateway's flow conditions and policies were chosen for.

## Recommendation
Reject requests whose raw path contains encoded slashes (`%2f`, `%5c`) or dot segments that resolve differently once decoded, with `400`, before any routing. Also make `verify_api_key` never use the request path (#10's `base_path`, required rather than optional), and make `strip_prefix` and the forwarded path use the same cleaned path the matcher used. The table rows above are the regression tests. Add rows for `%5c`, `%2e%2e`, and mixed-case `%2F` when the fix lands.
