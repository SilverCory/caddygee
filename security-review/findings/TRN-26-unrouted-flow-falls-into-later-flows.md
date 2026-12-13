# TRN-26: A flow whose RouteRules select no target falls through into later flows, which then run their steps and can route it

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | flow routes (`mapProxyEndpointRoutes`, `targetHandlers`) |
| Location | `internal/transpiler/mapper.go:273-315`, `:346-406` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-691 Insufficient Control Flow Management |
| Status | Open |

## Summary
Flows become `route @flow` blocks inside a subroute. Caddy routes aren't terminal, so when a matched flow's chain ends without a response, which happens when every RouteRule is conditional and none matches, Caddy carries on to the next route whose matcher matches. That flow's request steps run on a request Apigee would have given to the first flow only, and they can change what the RouteRules see. Path matchers of later flows are evaluated against the already stripped path, so `request.path` flows can also match wrongly (read in code, not tested).

## Details
- `mapper.go:273-291`: each flow route is steps, PostFlow steps and `targetHandlers`; with only conditional RouteRules that chain is `when <cond> { reverse_proxy }` and may write nothing.
- `mapper.go:312-322`: the next handler after the subroute is the endpoint's 404, but other matching flow routes and the fallback run first.

## Reproduction
`TestSecurity_TRN26_UnroutedFlowDoesNotFallIntoLaterFlow`: flow `admin` (`/admin/**`, no steps), flow `reads` (`request.verb = "GET"`, AssignMessage adds `X-Routed: 1`), one RouteRule on `request.header.x-routed = "1"`.
```text
GET /orders/admin/x -> 200 "be saw GET /admin/x"
```
Apigee runs only the `admin` flow, no RouteRule matches, and no backend is called.

## Impact
Steps from other flows run on requests they weren't written for, and a request a flow left unrouted can reach a backend. Needs conditional-only RouteRules whose inputs later flows' steps change.

## Recommendation
End every flow route with a terminal response when nothing in it responded (for example a 404 after `targetHandlers`, as the endpoint does), so only the first matching flow runs. Test: the test above must not reach the backend.
