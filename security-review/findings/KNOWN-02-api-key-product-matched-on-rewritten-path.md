# KNOWN-02: API key products matched against a path rewrites can change

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | `verify_api_key` |
| Location | `modules/apigeecompat/verify_api_key.go` (`findMatchingProduct`) |
| Affects | master; the closed PR #9 made it worse; PR #10 fixes it |
| Attacker | Internet client holding any valid API key |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (PR #10 merged; base_path required, also inside nested flow routes) |

## Summary
Products were matched against the request path at the point the policy ran. Transpiled routes strip the base path first, so a key whose product covered the stripped path was accepted by a different proxy. PR #9's attempt to also accept the path the client sent widened this further.

## Details
- **Master:** a client sends `/orders/x/y` to the `/orders` proxy. `uri strip_prefix /orders` leaves `/x/y`. A key whose product is based at `/x` matches, using a plain `strings.HasPrefix` with no segment boundary, and is accepted by the orders proxy. To work at all, products had to use `base_paths: ["/"]`, so every key worked on every proxy.
- **PR #9 (closed):** also accepting the client-sent path let a route that rewrites `/admin/x` to `/orders/x` accept an `/admin` key on the orders proxy.

## Reproduction
`modules/apigeecompat/verify_api_key_rewrite_bypass_test.go` on `fix/verify-api-key-base-path` covers both cases.

## Impact
A key for one proxy grants access to another proxy whose path suffix falls under the first proxy's base path. Where products use `["/"]`, any key grants access to every proxy.

## Recommendation
PR #10: the transpiler sets `base_path` on each `verify_api_key` to the proxy's `BasePath`, and products must cover it on a segment boundary. No request path is used.
