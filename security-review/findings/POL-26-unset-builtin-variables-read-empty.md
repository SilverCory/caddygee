# POL-26: Conditions on Apigee built-in variables the gateway never sets, such as `message.*`, evaluate as empty

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | when (condition evaluator), transpiler step conditions |
| Location | `modules/apigeecompat/condition_eval.go:464-481` (`checkVariableName`), `:580-618` (`resolveVar`); `internal/transpiler/policies.go:141-150` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-636 Not Failing Securely ('Failing Open') |
| Status | Open |

## Summary
This is an incomplete fix of POL-06. `checkVariableName` refuses unknown `request.*` variables so they fail closed, but every other name falls through to the flow state. Apigee built-ins the gateway never sets, such as `message.header.X`, `message.verb`, `message.path`, `system.time.hour`, `proxy.client.ip` or `client.host`, therefore always read as `""`. A step guard such as `message.header.X-Original-URL != null` → RaiseFault never fires. The transpiler accepts these in request flows (it only refuses `response.`, `message.` and `error.` in response flows).

## Details
- `condition_eval.go:467-469`: `if !strings.HasPrefix(lower, "request.") { return nil }`.
- `resolveVar` resolves only `request.*`, `proxy.pathsuffix`, `proxy.basepath` and `client.ip` from the request; anything else is `fs.GetString(name)`.
- `!= null` and `= "value"` guards fail open; `= null` and `!=` guards fail closed. Which one a bundle uses decides the effect. Header suffixes such as `.values.count` are TRN-25.

## Reproduction
Bundle with PreFlow step `RaiseFault` on `message.header.X-Original-URL != null` transpiles to `when "message.header.X-Original-URL != null" { raise_fault ... }`. `TestSecurity_POL26_UnsetBuiltinVariablesFailClosed` (`modules/apigeecompat/security_pol2_test.go`): with `X-Original-URL: /admin` on the request, both `message.header.X-Original-URL != null` and `message.verb = "GET"` are false.

## Impact
Guards written against Apigee's `message` alias or other built-ins are silently skipped, so requests the bundle meant to refuse (for example ones carrying an `X-Original-URL` override for an IIS or Symfony backend) reach the upstream.

## Recommendation
Resolve `message.*` as `request.*` in request flows, and refuse at parse time (in both `parseCondition` and the transpiler) any variable in a built-in Apigee namespace the gateway doesn't set: `message.`, `response.`, `error.`, `fault.`, `system.`, `target.`, `organization.`, `apiproxy.`, `current.`, and `proxy.`/`client.` names other than those resolved. Keep the test above.
