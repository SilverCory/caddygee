# TRN-14: AND of two conditions on the same variable is emitted as OR, widening the flow

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | condition translation (`internal/condition`) |
| Location | `internal/condition/matcher.go:283-286`, `:340`, `:353-362`, `:291-292` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (AND of one variable kept as AND, in a CEL expression when the fields can't hold it) |

## Summary
`collect` handles `and` by collecting both sides into the same `CaddyMatcher`. Repeated path or method constraints are appended to one `Paths` or `Methods` list. Caddy ORs the values of one matcher, so `A and B` on the same variable becomes `A or B`, and the result reports no Unsupported warning. A flow meant for the intersection matches the union, and steals requests from the flows after it (Apigee runs only the first matching flow).

## Details
| Condition | Emitted | Effect |
|---|---|---|
| `proxy.pathsuffix MatchesPath "/admin/**" and proxy.pathsuffix MatchesPath "/**/export"` | `path /orders/admin/** /orders/**/export` | every `.../export` and every `/admin/x` |
| `request.verb = "GET" and request.verb = "POST"` | `method GET POST` | always-false becomes GET or POST |
| `proxy.pathsuffix StartsWith "/internal" and (proxy.pathsuffix = "/a" or proxy.pathsuffix = "/b")` | `path /orders/internal* /orders/a /orders/b` | all of `/internal*`, plus `/a` and `/b` |

The OR-of-paths branch (`collectOrPaths`, `matcher.go:291-292`) appends into the same list that AND already filled.

## Reproduction
`internal/condition/security_trn_test.go`: `TestSecurity_TRN14_AndOfSameVariableNotWidenedToOr` evaluates the translated matcher with Caddy's own `MatchPath`/`MatchMethod`:
```text
proxy.pathsuffix MatchesPath "/admin/**" and proxy.pathsuffix MatchesPath "/**/x": emitted matcher accepts GET /b/x
request.verb = "GET" and request.verb = "POST": emitted matcher accepts GET /
```
`FuzzConditionMatcherNotMorePermissive` finds it from a generated grammar, as well as TRN-04's cases. Transpiling the first row in a bundle gives the `@orders_x { path /orders/admin/** /orders/**/export }` matcher shown above.

## Impact
A flow with a narrow AND condition and no auth (for example a public export endpoint) also matches requests meant for later, authenticated flows.

## Recommendation
Build the matcher from the AST as matcher sets: AND becomes one set whose fields must all hold (use `expression`, or nested `not`/separate matchers when the same field repeats), and OR becomes multiple matcher sets. Reject the condition when it can't be expressed. Keep `FuzzConditionMatcherNotMorePermissive` in CI as the invariant.
