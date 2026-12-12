# TRN-06: The `when` evaluator treats unknown operators, `&&` and `||` as a truthy variable test and ignores the rest of the expression

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | `when` module (`evalCondition`) |
| Location | `modules/apigeecompat/conditional.go:114-142`, `:185-210`, `:212-224`, `:280-289`, `:389-393` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client |
| CWE | CWE-697 Incorrect Comparison |
| Status | Fixed on release (when parses conditions with a full Apigee grammar once at provision; anything it can't parse never matches, even under NOT, and is logged at warn) |

## Summary
`evalComparison` only knows `= == != > < >= <= MatchesPath Matches StartsWith`. For any other operator (`~~`, `JavaRegex`, `~`, `~/`, `=|`, `:=`, `Like`, `EqualsCaseInsensitive`), it treats the left side as a boolean variable. A non-empty request path or verb is "true". The remaining tokens are returned as `rest`, and `evalAnd`/`evalOr` stop because they only recognise the words `and`/`or`, so the rest is ignored. `&&` and `||` are ignored the same way. Step conditions guarding auth policies therefore evaluate to a constant, and `NOT (...)` forms disable the policy for every request.

## Details
- `conditional.go:191-195`: `if !isComparisonOp(op) { return resolveVarBool(left, r, fs), rest }`.
- `:118`, `:133`: only `or ` and `and ` (case-insensitive) continue the loop. Any other leftover text is dropped, and `evalCondition` discards `rest` (`:105`).
- Related deviations in the same evaluator:
  - `=` is case-insensitive (`strings.EqualFold`, `:219`), while `!=` is case-sensitive (`:224`). Apigee's `=` is case-sensitive.
  - The Caddyfile parser rebuilds the condition from `h.RemainingArgs()` (`:389-393`), which strips quotes. `request.header.x = "a b"` becomes `... = a b`, which compares to `a` and drops `b`.
  - There is no parse error path. A malformed condition silently evaluates to something, rather than failing provisioning.

## Reproduction
c7 (base `/orders`): PreFlow step `Deny` (RaiseFault 401) with `<Condition>NOT (proxy.pathsuffix ~~ "/public/.*")</Condition>`, meaning "require auth except on /public".
```text
GET /orders/public/x -> 200
GET /orders/admin    -> backend saw GET /admin [200]     (expected 401)
```
c15: PreFlow `Deny` on `NOT (request.verb = "GET" && request.header.x-internal = "1")`. A GET without `x-internal` should be denied.
```text
GET /orders/x (no x-internal) -> backend saw GET /x [200]
```
The emitted `when` lines keep the operators verbatim (`when NOT (proxy.pathsuffix ~~ "/public/.*") {`), and `caddy adapt --validate` accepts them.

## Impact
Every conditional Step that uses a regex operator, `StartsWith` shorthand `=|`, `:=`, or C-style boolean operators evaluates incorrectly. In the common "skip auth for these paths" form (`NOT (... ~~ ...)` around VerifyAPIKey or VerifyJWT), the auth step never runs. The same evaluator also chooses conditional RouteRule targets, so the wrong upstream can be selected.

## Recommendation
- Replace the ad-hoc evaluator with the AST from `internal/condition` (extended with `&&`, `||` and the regex and case-insensitive operators). Parse once in `Provision`, and fail provisioning on any unknown operator or trailing tokens.
- Implement JavaRegex/`~~` with `regexp`, using a compile-time size limit, and make `=` case-sensitive.
- Make the Caddyfile parser take the condition as a single quoted token, or re-quote it, so string literals survive.
- Tests: `evalCondition` returns false for `request.path ~~ "^/x$"` on `/y`, and true for `NOT (a && b)` when `b` is false. Provisioning `when foo ~~~ bar` fails.
