# POL-19: Debug tokens are forwarded to tenant backends, which can reuse them on every proxy

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | flow_state debug mode |
| Location | `modules/apigeecompat/state.go:84-105` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant operating a backend behind the gateway |
| CWE | CWE-201 Insertion of Sensitive Information Into Sent Data |
| Status | Open |

## Summary
`flow_state` reads the debug token from `X-Apigee-Debug` or `?_debug=` but leaves both on the request. `reverse_proxy` forwards them to the backend, and callouts built from the request can carry them further. Tokens never expire and are not tenant-scoped (POL-15), so any tenant's backend that logs headers collects tokens that turn on debug logging for every other tenant's proxies.

## Details
`ServeHTTP` only reads the values (`r.Header.Get("X-Apigee-Debug")`, `r.URL.Query().Get("_debug")`) and passes `r.WithContext(ctx)` on unchanged.

## Reproduction
`TestSecurity_POL19_DebugTokenNotForwardedUpstream` in `modules/apigeecompat/security_pol_test.go`: after `flow_state`, the next handler still sees both the header and the query parameter.

## Impact
Low while the gateway logs at INFO (see POL-15). Leaks a gateway-wide credential to every backend a debug request touches.

## Recommendation
Delete `X-Apigee-Debug` and remove `_debug` from `r.URL.RawQuery` in `flow_state` before calling `next`, whether or not the token verified. The test above guards it.
