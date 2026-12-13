# POL-22: A JavaScript object with a cycle, stored as a flow variable, crashes the whole gateway process

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | js_callout, FlowState.GetString |
| Location | `modules/apigeecompat/javascript_callout.go:164-168`, `modules/apigeecompat/condition_eval.go:642-674` (`flowValueString`) |
| Affects | release |
| Attacker | bundle author or tenant with deploy rights |
| CWE | CWE-674 Uncontrolled Recursion |
| Status | Open |

## Summary
The POL-05 fix made `FlowState.GetString` format any stored value, falling back to `json.Marshal` and then `fmt.Sprint`. `context.setVariable` stores `goja.Value.Export()`, which turns a JavaScript object with a self-reference into a Go map that contains itself. `json.Marshal` refuses the cycle, and `fmt.Sprint` then recurses until the goroutine stack exceeds 1 GB. Go reports `fatal error: stack overflow`, which no `recover` can catch, so the Caddy process exits and every tenant's traffic on that instance fails.

## Details
- `javascript_callout.go:164-168`: `fs.Set(name, call.Argument(1).Export())`.
- `condition_eval.go:669-673`:
  ```go
  b, err := json.Marshal(v)
  if err != nil {
      return fmt.Sprint(v)
  }
  ```
- Any later read of the variable triggers it: the same script's `context.getVariable`, a `when` condition, an `assign_message` template, a `quota` identifier or a `service_callout` URL.
- The fragment policy allows `js_callout`, so any tenant's proxy can contain such a script. POL-08 (deferred) covers CPU and memory exhaustion inside the script; this crash happens in Go code after the script has finished, needs one request, and takes the process down instead of slowing it.

## Reproduction
`TestSecurity_POL22_CyclicJSValueDoesNotCrashGateway` (`modules/apigeecompat/security_pol2_test.go`) runs this script in a child test process:
```javascript
var o = {}; o.self = o; context.setVariable("x", o); context.getVariable("x");
```
The child exits with `fatal error: stack overflow` (`fmt.(*pp).printValue` recursing).

## Impact
One request to a tenant's proxy kills the gateway instance it lands on, dropping all in-flight requests for every tenant. Repeating it keeps instances restarting. A bundle can also do this by accident, for example by storing a parsed object graph with back-references.

## Recommendation
Make `setVariable` store only primitives: strings, numbers and booleans, and JSON text for objects and arrays produced inside the runtime (`JSON.stringify`, which throws on cycles inside the script's time budget). Never call `fmt.Sprint` on arbitrary values in `flowValueString`; return `""` (or an error that fails the request) for types it doesn't know. The test above guards the crash.
