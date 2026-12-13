# POL-29: `extract_vars` path patterns match the full request path in PreFlow, not `proxy.pathsuffix`

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | extract_vars |
| Location | `modules/apigeecompat/extract_variables.go:34-36`, `:84-100` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-706 Use of Incorrectly-Resolved Name or Reference |
| Status | Open |

## Summary
`PathPatterns` are documented as matched against `proxy.pathsuffix`, but `ServeHTTP` matches `r.URL.Path`. Inside a flow route that is the path after `uri strip_prefix`; in PreFlow, which runs before the strip, it still has the base path. A PreFlow pattern `/users/{id}` therefore never matches, and a pattern such as `/{kind}/{id}` matches with shifted segments: on `/orders/users/42` it sets `kind=orders` and `id=users/42`, a value containing `/`.

## Details
- `extract_variables.go:86`: `matchPattern(pattern, r.URL.Path)`.
- A trailing `{var}` takes the rest of the path, slashes included (`extract_variables.go:147-150`).
- `flow_state` already holds the correct suffix (`FlowState.paths.suffix`).

## Reproduction
`TestSecurity_POL29_ExtractVarsMatchesPathSuffix` (`modules/apigeecompat/security_pol2_test.go`) runs `flow_state { base_path /orders }` then `extract_vars` on `/orders/users/42`:
```text
/users/{id}     -> p.id = ""        (want "42")
/{kind}/{id}    -> p.id = "users/42"
```

## Impact
Variables the bundle extracts in PreFlow are missing or wrong. Where they feed a quota identifier, the quota collapses to one counter (as in POL-27); where they feed a `service_callout` URL, a multi-segment value adds path segments to the callout (POL-12); where a step guard checks them, it compares against the wrong value. The effect depends on the bundle.

## Recommendation
Match path patterns against `proxy.pathsuffix` from the flow state (falling back to `r.URL.Path` only without `flow_state`), and stop a trailing `{var}` at the next `/` unless the pattern says otherwise. Keep the test above.
