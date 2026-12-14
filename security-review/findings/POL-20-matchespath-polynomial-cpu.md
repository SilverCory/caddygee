# POL-20: `MatchesPath` with more than one `**` backtracks polynomially on long client paths

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | when (runtime evaluation) |
| Location | `modules/apigeecompat/conditional.go:297-332` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (against a proxy whose condition has two or more `**`) |
| CWE | CWE-1333 Inefficient Regular Expression Complexity |
| Status | Fixed on release (MatchesPath and Matches use a non-recursive greedy wildcard matcher, O(path x pattern)) |

## Summary
`globMatch` handles `**` by retrying the rest of the pattern at every position of the remaining path, recursively. Each additional `**` multiplies the cost by the path length. With a condition such as `proxy.pathsuffix MatchesPath "/**/items/**/export"` a client sends a long path that almost matches, and one request takes seconds of CPU on the shared gateway.

## Details
```go
for i := 0; i <= len(s); i++ {
    if globMatch(rest, s[i:]) {
        return true
    }
}
```
There is no memoisation. A pattern ending in `**` returns early, so only patterns with a `**` followed by more pattern are affected. Paths can be up to Go's default 1 MB header limit.

## Reproduction
Measured with `globMatch` against `"/a"` repeated N times:

| Pattern | Path length | Time |
|---|---|---|
| `/**/a/**/x` | 4 KB | 23 ms |
| `/**/a/**/x` | 16 KB | 0.4-1.3 s |
| `/**/a/**/a/**/x` | 2 KB | 0.29 s |
| `/**/a/**/a/**/x` | 8 KB | 15 s |

`TestSecurity_POL20_MatchesPathIsLinear` in `modules/apigeecompat/condition_eval_test.go` fails with 1.27 s for the 16 KB case.

## Impact
A handful of concurrent requests pins every CPU core of an instance, degrading all tenants. Requires a proxy condition with two or more `**`.

## Recommendation
Match path globs segment by segment with a dynamic-programming or two-pointer algorithm (linear for one `**`, O(segments × pattern) in general), or compile the glob to an RE2 regexp at Provision time. The test above guards it.
