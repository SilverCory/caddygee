# POL-15: Debug tokens never expire, work on every tenant's proxies, are accepted in the query string, and revocation fails open

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | flow_state debug mode, debug tokens |
| Location | `modules/apigeecompat/debug.go:72-108`, `state.go:84-105`, `state.go:109-135`, `state.go:60-62` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | holder of any debug token (see SRV note on who can mint one) |
| CWE | CWE-613 Insufficient Session Expiration |
| Status | Open |

## Summary
A debug token is `id.b64(sub).HMAC(id.sub)` with no expiry, no audience and no tenant scope. Once issued it enables debug logging on every proxy forever unless its ID is put on the blocklist, and the blocklist check passes the token when Firestore errors. Tokens are also accepted in `?_debug=`, which ends up in access logs, browser history and `Referer` headers.

## Details
- No `exp`/`iat` in the signed payload (`debug.go:72-81`, `86-102`).
- `state.go:92-95`: header, then `r.URL.Query().Get("_debug")`.
- `state.go:132-134`: on any Firestore error other than NotFound, `isBlocked` returns false.
- `DEBUG_SIGNING_KEY` is used as raw bytes with no minimum length (`state.go:60-62`).
- What debug mode exposes: `debugLog` lines at DEBUG level to the gateway's log, including `extract_vars` extracted values (`extract_variables.go:79-82`, often bearer tokens), service callout URLs with substituted values, and conditions. The Cloud Run global block sets `level INFO` by default (`emitter_caddyfile.go:22-24`), so nothing is written unless an operator lowers the level; debug mode never changes responses.

## Reproduction
Not run. Read in code.

## Impact
Low while the log level is INFO. If DEBUG logging is enabled, any holder of an old or leaked token can make the gateway write other tenants' credentials into logs (readable by whoever has log access, and increasing log cost).

## Recommendation
Add an expiry (e.g. 1 h) and the tenant project to the signed payload and reject tokens for other tenants' routes; drop the query parameter; fail closed on blocklist errors; require a 32-byte signing key; redact secret-bearing fields in debug logs. Tests: expired token and wrong-tenant token do not enable debug; Firestore error disables debug.
