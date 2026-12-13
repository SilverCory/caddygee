# TRN-17: MatchesPath `**` matches zero segments in `when` but not in flow matchers, so `/admin/**` flows skip `/admin`

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | condition translation (`globPath`) and the `when` evaluator (`pathGlobMatch`) |
| Location | `internal/condition/matcher.go:318-333`; `modules/apigeecompat/condition_eval.go:515-547`; `internal/condition/security_trn_test.go` (`TestSecurity_TRN04_MatchesPathGlobSemantics`) |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Open |

## Summary
The TRN-04 fix translates `**` to `.*` between literal slashes, so a flow on `MatchesPath "/admin/**"` needs `/admin/` plus something, `/a/**/b` needs at least `/a//b`, and `/**/export` needs `//export`-shaped input. The `when` evaluator (POL-20 fix) lets `**` match zero segments, so the same conditions as step conditions match `/admin`, `/a/b` and `/export`. The two halves of the TRN-04 fix disagree, against its own recommendation to share one implementation and test table. This is an incomplete fix of TRN-04.

## Details
- `matcher.go:319-333`: `**` → `.*`, `*` → `[^/]*`; `/admin/**` becomes `^(?i:/orders)/admin/.*$`.
- `condition_eval.go:525-547`: `pathGlobMatch` treats a `**` segment as zero or more segments.
- `TestSecurity_TRN04_MatchesPathGlobSemantics` asserts `/admin/**` must not match `/admin`, while the round 1 recommendation translated a trailing `/**` as `path <prefix> <prefix>/*`, which does.
- The runtime also rejects `**` inside a segment (`/a**`), which the translator turns into `.*` across segments.

## Reproduction
`TestSecurity_TRN17_MatchesPathFlowAgreesWithStep` serves one bundle with the conditions as flows with `Deny`, plus `rest` on `/**`, and one with the same conditions as PreFlow `Deny` steps:
```text
suffix     flow   step
/admin     200    401
/a/b       200    401
/export    200    401
/admin/x   401    401
```
`FuzzTRN2MatchesPathFlowAgreesWithWhen` checks the two evaluators agree.

## Impact
A flow that protects `/admin/**` leaves `/admin` itself, often the collection or index route, to the next flow or the PostFlow fallback, without the flow's auth steps. `/a/**/b` and `/**/x` flows miss their zero-segment form. A bundle author who tests the condition as a step sees it cover these paths.

## Recommendation
Pick one MatchesPath semantics (Apigee's), implement it once, and use it for both the flow translation and `when`; reject `**` that isn't a whole segment in both. Update `TestSecurity_TRN04_MatchesPathGlobSemantics` and the POL-20 tests to a shared table, and keep the fuzz target above.
