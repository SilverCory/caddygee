# TRN-15: A conditional NoRoute RouteRule is skipped, so its requests go to the next target

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Likely (read in code, not run) |
| Component | Transpiler RouteRule mapping |
| Location | `internal/transpiler/mapper.go` (`resolveTargetForEndpoint`) |
| Affects | release |
| Attacker | Internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (RouteRules translate in order, first match wins; a matching NoRoute rule runs the ProxyEndpoint response steps and answers 200 without calling a backend) |

## Summary
In Apigee, a RouteRule with a condition and no target (a "NoRoute" rule) means matching requests reach no backend. The transpiler skips such a rule, so a matching request falls through to the next RouteRule's target. A bundle that uses a conditional NoRoute rule to keep some requests away from the backend sends them there instead. Found while fixing TRN-07.

## Details
`resolveTargetForEndpoint` builds one conditional target per RouteRule with a TargetEndpoint and URL. A RouteRule without a TargetEndpoint has nothing to add and is dropped, so its condition never takes effect. Apigee evaluates RouteRules in order and stops at the first match, including a NoRoute rule.

## Reproduction
Not run. A ProxyEndpoint with `<RouteRule name="none"><Condition>request.verb = "DELETE"</Condition></RouteRule>` followed by `<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>`: a `DELETE` reaches the default target, where Apigee would send no request to any backend.

## Impact
Requests a bundle meant to keep from the backend reach it, without any policy the bundle intended for that case.

## Recommendation
Translate RouteRules in order with first-match semantics. A matching NoRoute rule ends routing: run the PostFlow and response steps with no upstream, as Apigee does, or answer with a fixed status. If the gateway can't express a rule exactly, fail the transpile. Test: a conditional NoRoute rule ahead of a default target, with the condition matching, never reaches the upstream.
