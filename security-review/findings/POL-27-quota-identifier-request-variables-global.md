# POL-27: A quota identified by `client.ip` or a request header shares one counter between all clients

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | quota, FlowState.Get |
| Location | `modules/apigeecompat/quota.go:124-128`, `modules/apigeecompat/context.go:265-280`; transpiler `internal/transpiler/mapper.go:957-974` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-770 Allocation of Resources Without Limits or Throttling |
| Status | Open |

## Summary
`quota` reads its identifier with `fs.GetString(q.IdentifierRef)`. The flow state only knows variables a policy has set, plus the three path variables. `client.ip`, `request.header.X` and `request.queryparam.X` are resolved by the `when` evaluator from the request, but not by `FlowState.Get`, so they read as `""`. Every client then counts against the same counter. The transpiler emits `<Identifier ref="client.ip"/>`, a common Apigee pattern for per-client rate limits, unchanged.

## Details
- `quota.go:126-128`: `id = fs.GetString(q.IdentifierRef)`; an empty id is a valid identifier, so `counterKey` hashes one shared key.
- `context.go:266-279`: `Get` special-cases only `proxy.basepath`, `request.path` and `proxy.pathsuffix`.
- The same gap affects other readers of flow variables: `assign_message` templates (`{request.header.x}` stays literal), `service_callout` URLs and `js_callout` `getVariable`.

## Reproduction
Transpiling a Quota policy with `<Identifier ref="client.ip"/>` gives `quota { allow 100 interval ... identifier_ref client.ip }`. `TestSecurity_POL27_QuotaIdentifierFromRequestVariables` (`modules/apigeecompat/security_pol2_test.go`): with `allow 1`, a request from 198.51.100.1 followed by one from 198.51.100.2 gets 429, for `client.ip`, `request.header.x-client-id` and `request.queryparam.client`.

## Impact
A per-client quota becomes a global one. One client using up the allowance gets every other client of that proxy refused with 429 for the rest of the window, a cheap denial of service against the tenant's API.

## Recommendation
Resolve request variables in one place: give `FlowState` the request at creation, and have `Get` resolve `request.*`, `client.ip` and the other built-ins the same way `resolveVar` does. Make `quota` refuse the request (or fail the deploy) when `identifier_ref` is set but resolves to nothing, rather than using the shared counter. Keep the test above.
