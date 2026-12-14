# TRN-12: `when` MatchesPath matching is super-linear in the request path, so one request can pin a CPU for seconds

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | `when` module (`globMatch`) |
| Location | `modules/apigeecompat/conditional.go:297-332` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (precondition: a step or RouteRule condition with two or more `**` in a MatchesPath/Matches pattern) |
| CWE | CWE-1333 Inefficient Regular Expression Complexity |
| Status | Fixed on release (Duplicate of POL-20, fixed with it) |

## Summary
`globMatch` handles `**` by retrying the rest of the pattern at every offset of the remaining path, recursively, with no memoisation. Each additional `**` multiplies the work by the path length. The path is attacker-controlled and Go accepts request lines up to 1 MB. A 32 KB path against `/**/a/**/b` takes about 1.5 s of CPU, and the time grows faster than quadratically.

## Details
```go
for i := 0; i <= len(s); i++ {
    if globMatch(rest, s[i:]) { // conditional.go:310-312
        return true
    }
}
```
This runs for every Step, RouteRule and conditional-target `when`, before any authentication step that comes later in the chain.

## Reproduction
`modules/apigeecompat/condition_eval_external_test.go`: `TestSecurity_TRN12_GlobMatchBoundedOnLongPath`.

| Path length | Time (`/**/a/**/b`, path `/a/a/a/...`) |
|---|---|
| 2 KB | 14 ms |
| 8 KB | 138 ms |
| 32 KB | 1.5–3.1 s |

## Impact
Each request with a long path that matches the pattern repeatedly occupies a CPU for seconds, before auth runs. A few concurrent requests exhaust a Cloud Run instance and push autoscaling costs up. This needs a bundle with two or more `**` in one pattern (for example `/**/v1/**/export`).

## Recommendation
Compile each MatchesPath pattern once in `Provision` to an anchored RE2 regexp (`**` → `.*`, `*` → `[^/]*`), which runs in linear time. Alternatively use a DP matcher. Also cap the evaluated path length. Share the implementation with the static translator (see TRN-04). The test asserts one evaluation on a 32 KB path finishes under 250 ms.
