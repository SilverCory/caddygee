# POL-05: Boolean and numeric flow variables read as empty in conditions, so JWT-claim and JavaScript-flag guards fail open

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | when, js_callout, verify_jwt, quota, service_callout, assign_message |
| Location | `modules/apigeecompat/context.go:35-42` (`GetString`), `javascript_callout.go:163-167`, `verify_jwt.go:166-170`, `conditional.go:274-276` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client, depending on the proxy's conditions |
| CWE | CWE-704 Incorrect Type Conversion or Cast |
| Status | Fixed on release (FlowState.GetString formats booleans, numbers and JSON values as strings) |

## Summary
`FlowState.GetString` returns `""` for any non-string value. `verify_jwt` stores decoded claims with their JSON types (bool, float64, arrays) and `js_callout`'s `setVariable` stores `Export()`ed values (bool, int64, float64). Every consumer reads through `GetString`, so these variables look unset. In Apigee all flow variables compare as strings, so `jwt.VJ.decoded.claim.email_verified = false` or `blocked = true` work there; here they are always false and the guarded RaiseFault is skipped.

## Details
```go
// context.go
str, _ := v.(string)
return str
```
- `verify_jwt.go:169`: `fs.Set(prefix+k, val)` with `val` from `map[string]interface{}` claims.
- `javascript_callout.go:165`: `val := call.Argument(1).Export()`; `getVariable` also returns `null` for these.
- `conditional.go:275`: `fs.GetString(name)`; `resolveVarBool` then treats `""` as false.
- `quota.go:129-145` reads `LimitRef`/`IntervalRef` the same way, so a numeric limit set by JS falls back to `Allow` (or pass-through when `Allow` is 0).

## Reproduction
Scratch tests for conditions and a JavaScript boolean variable:
```
fs jwt.VJ.decoded.claim.email_verified=false (bool)
  `jwt.VJ.decoded.claim.email_verified = false` => false
JS: context.setVariable("blocked", true); context.setVariable("n", 5)
  `blocked = true` => false, `blocked` => false, `n > 3` => false
```

## Impact
Common Apigee patterns such as "JavaScript computes a deny flag, RaiseFault on `flag = true`" or "RaiseFault when `claim.email_verified = false`" or numeric tier/scope checks on claims silently stop enforcing.

## Recommendation
Stringify on write (`fmt.Sprint`, `strconv.FormatBool`, integer floats without exponent, JSON for arrays/objects) in `FlowState.Set`, or make `GetString` format non-string values. Regression tests: bool/number from JS and JWT compare equal to `true`/`5` in `when`.
