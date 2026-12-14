# TRN-16: The transpiler strips backslashes and collapses whitespace in condition literals, so `\d` and `\.` change meaning in flow matchers

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | condition parser (`internal/condition`), step condition normalisation (`internal/transpiler`) |
| Location | `internal/condition/condition.go:264-283`, `internal/condition/matcher.go:210-213`, `internal/transpiler/mapper.go:560-563`; runtime counterpart `modules/apigeecompat/condition_eval.go:182-205` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (one literal scanner for flow matchers and `when`: only the delimiting quote is escaped, whitespace in literals kept) |

## Summary
The TRN-11 fix made `condition.Parse` remove the backslash from every `\x` pair in a string literal. Flow conditions are translated from that parsed value, so a JavaRegex `"/users/\d+"` becomes the RE2 pattern `/users/d+` and `"/a\.css"` becomes `/a.css`. The `when` evaluator, which runs the same conditions on steps, keeps every backslash except `\"`. A flow that guards `/users/{id}` with an auth step no longer matches `/users/42`, and the request goes to the next flow without that auth. Separately, `normaliseCondition` collapses runs of whitespace inside quoted literals in step, RouteRule and TargetEndpoint flow conditions.

## Details
- `condition.go:264-267`: the right operand is unquoted and passed to `unescapeLiteral`, which drops each backslash (`condition.go:272-283`).
- `matcher.go:210-213`: the unescaped value is compiled as the regex for `proxy.pathsuffix`/`request.path`; the same happens for headers (`:238-243`) and CEL variables (`:277-282`).
- `condition_eval.go:182-205`: the runtime lexer only unescapes `\<quote>` ("so regexp backslashes survive"). The project's two parsers disagree on the same text.
- Effects: `\d`, `\w`, `\s` become the letters `d`, `w`, `s` (the flow stops matching digits, word characters, spaces); `\.`, `\*`, `\+`, `\?` become metacharacters (the flow matches more); `\\d` becomes `\d`.
- `mapper.go:560-563`: `strings.Fields` + join collapses whitespace everywhere in the condition, including inside quoted literals, so `request.header.x-mode = "a  b"` reaches `when` as `"a b"`.

## Reproduction
`TestSecurity_TRN16_RegexEscapesKeptInFlowConditions` in `internal/transpiler/mapper_test.go`, base `/orders`, `Deny` = RaiseFault 401 standing in for auth:
```text
flow user: proxy.pathsuffix ~~ "/users/\d+" + Deny; flow rest: MatchesPath "/**"
  emitted: path_regexp "^(?i:/orders)(?:/users/d+)$"
  GET /orders/users/42  -> 200 from the backend (flow skipped)
  GET /orders/users/ddd -> 401
flow css: ~~ "/public/[a-z]+\.css" (no auth); flow rest: "/**" + Deny
  GET /orders/public/ab_css -> 200 via the unauthenticated flow
PreFlow step Deny when request.header.x-mode = "a  b"
  GET with X-Mode: "a  b" -> 200 (condition became "a b")
```
The same `"/pre/\d+"` as a PreFlow step condition correctly denies `/pre/1`. `FuzzTRN2JavaRegexFlowAgreesWithWhen` (`modules/apigeecompat/condition_eval_external_test.go`) compares the two evaluators.

## Impact
Any flow condition using a regex escape class protects the wrong set of paths. Digit and word classes are the usual way to scope an id route, so the flow's auth, quota and other steps are skipped for exactly the requests they were written for, which then reach the upstream through a broader flow or the PostFlow fallback. Escaped dots widen public flows. Precondition: the bundle uses a backslash in a flow condition literal.

## Recommendation
Use one literal syntax in both parsers: only `\"` and `\'` (and, if Apigee needs it, `\\`) are escapes; every other backslash is kept. Don't collapse whitespace inside quoted literals in `normaliseCondition`; trim only outside quotes. Better, have the transpiler and `when` share one tokenizer. Regression tests: the test above, and a table that translates each condition with `condition.Translate` and evaluates it with `when` on the same requests.
