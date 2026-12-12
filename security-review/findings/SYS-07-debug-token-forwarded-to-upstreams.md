# SYS-07: Debug tokens are forwarded to every tenant's upstream

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `flow_state` debug token handling and `reverse_proxy` |
| Location | `modules/apigeecompat/state.go` (`FlowStateManager.ServeHTTP` reads `X-Apigee-Debug` and `_debug` but doesn't remove them) |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | the operator of any tenant's backend, or anything logging at that backend |
| CWE | CWE-201 Insertion of Sensitive Information Into Sent Data |
| Status | Duplicate of POL-19 (kept for its test) |

## Summary
A debug token is a gateway-wide credential: it enables debug logging on every proxy, never expires (POL-15), and is issued to gateway operators. `flow_state` reads it from the `X-Apigee-Debug` header or the `_debug` query parameter, and leaves both on the request, so `reverse_proxy` hands the token to whichever tenant's backend serves the request. Every tenant's backend, and its access logs, collects the debug tokens of operators who debug requests through it.

## Details
`FlowStateManager.ServeHTTP` calls `r.Header.Get("X-Apigee-Debug")` and `r.URL.Query().Get("_debug")`, verifies the token, and passes the request on unchanged. Nothing later in a transpiled route removes either value, and `reverse_proxy` forwards all end-to-end headers and the full query string.

## Reproduction
Rows in `TestSecurity_SYS04_MultiTenantClientAttacks` (`integration/security_sys_test.go`). The token is issued by the gateway's `/debug-token`:

```
debug token forwarded to upstream:
  client-supplied X-Apigee-Debug "." was forwarded to tenant A's upstream
debug token in query forwarded to upstream:
  tenant A's upstream received "/list?_debug=QMCOLKNVE3KYY.dGVzdC1wcm9qZWN0.DkMEuS6...", which contains "_debug="
```

## Impact
A tenant collects working debug tokens. Using one turns on verbose policy logging, including extracted variable values (see SYS-01 and POL-15), for its requests on any tenant's proxy. Those logs go to the gateway's log stream, which a tenant normally can't read, so the direct gain is small. The token also reaches backends that log query strings, which widens where an operator credential is stored.

## Recommendation
In `flow_state`, after reading the token, delete the `X-Apigee-Debug` header and the `_debug` query parameter from the request (updating `RawQuery`). Better, accept the token only in the header. The two table rows are the regression tests.
