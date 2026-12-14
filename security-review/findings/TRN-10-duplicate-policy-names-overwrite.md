# TRN-10: Two policy files with the same `name` silently replace each other, so a Step can run a different policy than the one reviewed

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | bundle parser |
| Location | `internal/apigee/parser.go:51-59`, `:181-185` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | bundle author (review evasion) |
| CWE | CWE-694 Use of Multiple Resources with Duplicate Identifier |
| Status | Fixed on release (duplicate policy names fail the parse) |

## Summary
`parsePolicies` stores each file as `bundle.Policies[p.Name] = p`, in `ReadDir` (filename) order. A second file whose root element has the same `name` attribute replaces the first, with no error. Apigee rejects such a bundle on import. A reviewer who opens `Verify-Key.xml` sees a VerifyAPIKey, while the Step `Verify-Key` actually runs whatever `zz-*.xml` declares.

## Details
- `parser.go:59`: `bundle.Policies[p.Name] = p`, with no duplicate check.
- `parser.go:181-185`: a missing `name` attribute falls back to the filename stem, so `name`-less files can collide with named ones too.

## Reproduction
c19: `policies/Verify-Key.xml` = `<VerifyAPIKey name="Verify-Key">...`, and `policies/zz-tracing.xml` = `<AssignMessage name="Verify-Key">` setting `X-Trace`. The PreFlow Step is `Verify-Key`.
```text
		flow_state
		assign_message {
			set_header X-Trace "1"
		}
```
There is no `verify_api_key`. Exit code 0.

## Impact
Auth is removed in a way that's easy to miss in code review. The impact is limited to bundle authors and to review processes that read policy files by filename.

## Recommendation
Return an error from `parsePolicies` on a duplicate name. Also check that the filename stem matches the `name` attribute, as Apigee tooling does. Test: two files with the same `name` make `ParseBundle` fail.
