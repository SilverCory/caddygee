# POL-16: CORS omits `Vary: Origin`, defaults to `*`, and answers every OPTIONS request without reaching the backend

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | cors |
| Location | `modules/apigeecompat/cors.go:57-100` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client |
| CWE | CWE-942 Permissive Cross-domain Policy with Untrusted Domains |
| Status | Open |

## Summary
Hardening gaps in the CORS handler. Origin matching itself is exact (case-insensitive), not regex or prefix, and `*` is never combined with a reflected origin, so there is no direct origin-reflection bug.

## Details
- When an allowed origin is reflected, no `Vary: Origin` is set, so a shared cache can serve one origin's `Access-Control-Allow-Origin` to another.
- An empty `allow_origins` becomes `*` (`cors.go:62`). Combined with POL-07 this is what makes conditional CORS policies wildcard.
- `allow_credentials true` with `*` is emitted as-is (browsers reject it, but it shows a misconfiguration nobody is warned about).
- `allow_origins null` would admit sandboxed/`file:` origins; there is no warning.
- Every `OPTIONS` request gets 204 without `Origin` or `Access-Control-Request-Method`, so non-CORS OPTIONS never reach the backend. It does not bypass auth for other methods.
- Headers are set before `next`, so a CORS-allowed origin also receives them on error responses from later policies (expected).

## Reproduction
Not run.

## Impact
Possible cache poisoning of CORS headers behind a shared cache; permissive defaults.

## Recommendation
Add `Vary: Origin` whenever the response depends on `Origin`; require explicit `allow_origins` (fail Provision when empty); reject `*` with credentials and warn on `null`; short-circuit only real preflights (`OPTIONS` with `Origin` and `Access-Control-Request-Method`). Unit tests for each.
