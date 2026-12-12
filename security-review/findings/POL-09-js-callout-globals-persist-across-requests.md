# POL-09: `js_callout` reuses JavaScript runtimes, so script globals leak one request's data into another

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | js_callout |
| Location | `modules/apigeecompat/javascript_callout.go:85-98`, `142-149` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (receives another user's values) |
| CWE | CWE-488 Exposure of Data Element to Wrong Session |
| Status | Open |

## Summary
Runtimes come from a `sync.Pool` and are returned after each request with only the `context` global deleted. Every top-level `var`, function, and change to built-ins stays in the runtime and is visible to the next request served by it. Apigee scripts are written assuming a fresh scope, so a variable assigned conditionally keeps the previous caller's value.

## Details
```go
defer func() {
    vm.ClearInterrupt()
    vm.GlobalObject().Delete("context")
    j.pool.Put(vm)
}()
```
`var` declarations are hoisted but not reset, so `if (cond) { var tok = ... }` leaves `tok` set from an earlier request when `cond` is false. The existing test `TestJavaScriptCallout_RuntimeReuse_NoLeakage` only checks flow variables, not JS globals.

## Reproduction
Overlay test `TestPOC_JSGlobalLeak`:
```js
if (context.getVariable("auth") !== null) { var tok = context.getVariable("auth"); }
context.setVariable("seen", String(tok));
```
Request 1 with `auth=alice-token`: `seen=alice-token`. Request 2 with no `auth`: `seen=alice-token`.

## Impact
Tokens, user IDs or other per-request data computed in a script can be attached to a different user's request (sent upstream as identity headers or returned in responses). Scope is one policy's runtime pool, so not cross-tenant.

## Recommendation
Run each request in a fresh scope: either create a new runtime per request (goja startup is cheap compared to a network hop, and the compiled `*goja.Program` is already shared), or wrap the source in a function (`(function(){ ... })()`) at compile time and freeze built-ins after loading libraries. Extend the existing reuse test with the script above.
