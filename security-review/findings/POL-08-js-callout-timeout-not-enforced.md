# POL-08: `js_callout` timeout does not stop native operations, has no memory limit, and `timeout_ms` is uncapped

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | js_callout |
| Location | `modules/apigeecompat/javascript_callout.go:67-69`, `220-245`, `262-268` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant or bundle author; internet client where a script runs a backtracking regex on request data |
| CWE | CWE-400 Uncontrolled Resource Consumption |
| Status | Open |

## Summary
The timeout relies on `goja.Runtime.Interrupt`, which is only checked between VM instructions. Long native calls (`String.prototype.repeat`, `Array.prototype.sort`/`fill`, regexes that fall back to `regexp2`) run to completion, and `ServeHTTP` blocks on `<-done` until they finish. There is no memory limit, and `timeout_ms` from the fragment is accepted without an upper bound. One script on one proxy can pin CPU cores and exhaust memory for the whole shared gateway.

## Details
```go
case <-time.After(timeout):
    vm.Interrupt(...)
    <-done // drain the goroutine   — waits for the native call
```
goja compiles patterns with backreferences or lookaround with `dlclark/regexp2` (backtracking, no match timeout set). If a script applies such a regex to a header or query value, a client can trigger it.

## Reproduction
Overlay test `TestPOC2_JSNative` with `timeout_ms 50`:

| Script | Result |
|---|---|
| `while(true){}` | stopped after 50 ms |
| `"x".repeat(1<<29)` | returned after 8.6 s, 516 MB allocated |
| `/^(a+)+\1b$/.test("aaaa…a")` (47 chars) | still running after 10 s |
| `new Array(1<<26)` + `fill` + `sort` | still running after 10 s |

## Impact
CPU and memory exhaustion of the shared Cloud Run instance, affecting all tenants: OOM kills and request queueing. Request goroutines stay blocked well past the configured timeout.

## Recommendation
Cap `timeout_ms` (e.g. 1000 ms) at Provision. Run scripts with a memory ceiling: goja has no allocator limit, so either cap string/array sizes via a wrapper, check `runtime/metrics` heap growth from the watchdog, or move scripts to an engine with limits (e.g. a WASM sandbox). Set `regexp2` match timeouts (goja's `RegExp` options) or reject backtracking-only patterns at compile time. Do not block the request on `<-done` after the timeout: return 500 and discard the runtime instead of returning it to the pool. Test: the four scripts above return within 2× the timeout.
