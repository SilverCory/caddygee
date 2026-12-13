# TRN-25: Header conditions read `.values.count` suffixes as header names, and flows and `when` disagree on repeated and empty headers

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | condition translation and `when` variable resolution |
| Location | `internal/condition/matcher.go:220-245`, `:496-536`; `modules/apigeecompat/condition_eval.go:466-481`, `:608-610` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-697 Incorrect Comparison |
| Status | Open |

## Summary
Apigee header variables take suffixes: `request.header.X.values`, `.values.count`, `.values.string` and an index `.N`. Both the translator and `when` treat everything after `request.header.` as the header name, so `request.header.X-Tenant.values.count > 1` reads a header called `X-Tenant.values.count`, which is never present, and a guard against repeated headers never fires. The two evaluators also disagree with each other: Caddy's `header` matchers match if any value matches and treat an empty value as present, while `when` uses the first value and treats empty as null; `request.header.host` reads `r.Host` in a flow and an empty string in `when`.

## Details
- `matcher.go:220-225` and `condition_eval.go:475-479, 608-610`: the header name is the rest of the variable, dots included.
- Caddy `header`/`header_regexp` match any of the field's values; `when` uses `r.Header.Get`.

## Reproduction
`TestSecurity_TRN25_HeaderValuesCountNotReadAsHeaderName`: PreFlow `Deny` when `request.header.X-Tenant.values.count > 1`; a request with two `X-Tenant` headers reaches the backend (200).

Flow matcher compared with `when` (`apigeecompat.EvalCondition`) on the same request:
```text
request.header.x-a = null      X-A: ""          flow=false when=true
request.header.x-a = "v"       X-A: w, X-A: v   flow=true  when=false
request.header.x-a StartsWith "ab"  X-A: zz, X-A: abc  flow=true when=false
request.verb = "get"           GET              flow=true  when=false   (see TRN-22)
```

## Impact
Guards on header counts or indexed values fail open, and a header condition can select a flow while the same condition on a step doesn't hold, so a request can be routed one way and checked another. Clients control the headers, so the effect depends on what the bundle uses the condition for.

## Recommendation
Implement the Apigee suffixes in `when` and refuse them in flow conditions, or refuse them in both. Give flows and `when` one rule for repeated and empty headers (first value, empty is not null, as Apigee) and translate with CEL where Caddy's any-value matchers differ. Refuse `request.header.host` or resolve it to `r.Host` in both.

## Additional angle
The POL reviewer reproduced a stronger case: a request with an empty `X-Original-URL:` header followed by `X-Original-URL: /admin` skips a `request.header.X-Original-URL != null` guard, and the backend receives both values. A backend that trusts the last value then routes to `/admin`. This may warrant Medium once the backends in use are known.
