# POL-06: The `when` evaluator silently ignores `||`, `&&`, unknown operators and trailing tokens, and differs from Apigee on case and variables

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | when (runtime evaluation) |
| Location | `modules/apigeecompat/conditional.go:100-107`, `114-142`, `185-202`, `212-258`, `260-278`, `387-393` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client, depending on the proxy's conditions |
| CWE | CWE-697 Incorrect Comparison |
| Status | Fixed on release (same parser as TRN-06: C-style and/or, symbolic and word operators, case-sensitive =, := for case-insensitive, quoted literals kept by the Caddyfile parser, request.queryparam/uri/querystring and client.ip resolved) |

## Summary
`evalCondition` discards the unparsed remainder of an expression and never reports a parse error. Any syntax it does not know is either dropped or turned into a truthiness check on the left variable. Several valid Apigee forms therefore evaluate to a different result than in Apigee, in both the fail-open and fail-closed direction, with no warning at transpile, deploy or run time.

## Details
Observed results (request `GET /orders/v1/admin/users`, no `x` header):

| Condition | Apigee | caddygee | Why |
|---|---|---|---|
| `request.verb = "POST" || request.verb = "GET"` | true | false | `\|\|` not recognised; rest dropped |
| `request.header.x = "1" && request.verb = "POST"` | false | false | only first clause evaluated |
| `request.verb = "GET" && request.header.x = "1"` | false | **true** | second clause dropped |
| `proxy.pathsuffix ~~ "/admin.*"` (JavaRegex) | regex | true if path non-empty | unknown op → boolean of left var |
| `proxy.pathsuffix =\| "/orders"` (StartsWith) | true | false | unknown op |
| `request.verb == "GET" xyz garbage` | error | true | trailing tokens ignored |
| `role = "admin"` with role `ADMIN` | false | **true** | `=` uses `EqualFold` (`:=` is Apigee's case-insensitive op) |
| `role != "admin"` with role `ADMIN` | true | true | `!=` is case-sensitive, so `=` and `!=` are both true |
| `request.queryparam.debug = "true"` | per query | always false | `request.queryparam.*`, `request.uri`, `client.ip`, `request.formparam.*` etc. are not resolved |

Also:
- `Matches`/`Like` are treated as `MatchesPath` (`*` stops at `/`), and `Equals`, `NotEquals`, `GreaterThan`, `Is`, `JavaRegex`, `~`, `~/`, `!~`, `:=` are not recognised.
- The Caddyfile parser joins `when` args with spaces after the lexer has removed quotes (`conditional.go:392`), so `request.header.x = "a b"` becomes `= a b` and is evaluated as `= a` with `b` dropped. `splitParen` ignores quotes, so a literal `)` in a string breaks grouping.

## Reproduction
Overlay test `TestPOC_Conditions` (`scratchpad/review-POL/poc_test.go`); the table rows are its output.

## Impact
Any security step (VerifyAPIKey, RaiseFault, Quota) whose condition uses `&&`/`||`, symbolic operators, query parameters or case-sensitive comparison may run when it should not or be skipped when it should run. Example fail-open: a RaiseFault on `request.queryparam.admin = "true" || request.header.x-admin = "true"` never fires.

## Recommendation
Reuse a real parser (`internal/condition` already parses Apigee conditions at transpile time) and make the runtime evaluator reject unparsed trailing input and unknown operators at Provision, so the deploy fails instead of silently mis-evaluating. Support `&&`, `||`, the symbolic operators, `:=` (case-insensitive) with case-sensitive `=`, and the common request variables. Keep condition text quoted when emitting and parsing the `when` directive. Add a table test of the cases above.
