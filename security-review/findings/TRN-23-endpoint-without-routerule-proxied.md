# TRN-23: A ProxyEndpoint with no RouteRule is proxied to the bundle's first TargetEndpoint

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced); Apigee behaviour from its documented routing model, not run |
| Component | target selection (`resolveTargetForEndpoint`) |
| Location | `internal/transpiler/mapper.go:1058-1065`, `:297-309` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-284 Improper Access Control |
| Status | Open |

## Summary
Apigee only calls a TargetEndpoint that a matching RouteRule names; an endpoint without RouteRules calls no backend. `resolveTargetForEndpoint` instead returns the first TargetEndpoint with a URL, in directory order, as an unconditional target. An endpoint meant to answer locally (a status or mock endpoint) becomes an open path to a target that, in Apigee, is only reachable through another endpoint and its policies.

## Details
- `mapper.go:1058-1065`: no RouteRules → `pickTarget("", firstTargetWithURL)`.
- `mapper.go:307-309`: with no flows, the fallback route sends every request under the base path to that target with the suffix appended.

## Reproduction
`TestSecurity_TRN23_EndpointWithoutRouteRuleCallsNoTarget`: endpoint `default` at `/orders` with a `Deny` PreFlow and a RouteRule to `default`; endpoint `status` at `/orders-status` with no RouteRule.
```text
GET /orders/admin/export        -> 401
GET /orders-status/admin/export -> 200 "be saw GET /admin/export"
```

## Impact
Any backend path of the bundle's first target is reachable without the authentication of the endpoint that is meant to front it. Precondition: the bundle has an endpoint without RouteRules and a TargetEndpoint.

## Recommendation
Treat no RouteRules as no target (the existing no-target handling), or fail the transpile. Test: the test above must not reach the backend.
