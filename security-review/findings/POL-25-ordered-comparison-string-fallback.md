# POL-25: Ordered comparisons fall back to string order, so ` 5000` or `0x1388` pass a `> 100` guard

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | when (condition evaluator) |
| Location | `modules/apigeecompat/condition_eval.go:94-121` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-1024 Comparison of Incompatible Types |
| Status | Open |

## Summary
`compareOrdered` compares numerically only when both sides parse with `strconv.ParseFloat`; otherwise it compares strings. A client value with a leading space (` 5000`) or a hex form (`0x1388`) doesn't parse, and as a string it sorts below `100`. A guard such as `request.queryparam.limit > 100` → RaiseFault is skipped, while JavaScript (`Number`, `parseInt`), Python (`int`) and Java's `Double.parseDouble` read the value as 5000.

## Details
```go
c := strings.Compare(l, r)
lf, lerr := strconv.ParseFloat(l, 64)
rf, rerr := strconv.ParseFloat(r, 64)
if lerr == nil && rerr == nil { ... }
```
The literal `100` is numeric, so the author intended a numeric comparison; the client decides which branch runs.

## Reproduction
Step `when "request.queryparam.limit > 100" { raise_fault 400 }` in front of an echo upstream:
```text
?limit=5000      -> 400
?limit=%205000   -> upstream reached
?limit=0x1388    -> upstream reached
```
`TestSecurity_POL25_OrderedComparisonDoesNotFallBackToStrings` (`modules/apigeecompat/security_pol2_test.go`) shows `> 100` false and `<= 100` true for both values.

## Impact
Numeric guards on client values (page sizes, amounts, versions) can be bypassed when the backend parses numbers leniently. Requires a bundle with such a guard.

## Recommendation
When the literal is numeric, parse the value as a number after trimming whitespace; if it still isn't a decimal number, treat the comparison as an error that refuses the request (fail closed) rather than comparing strings. Keep the test above.
