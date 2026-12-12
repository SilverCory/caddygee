# CLI-09: Secret IAM read-modify-write uses policy version 1, so conditional bindings are not handled as the code assumes

| Field | Detail |
|---|---|
| Severity | Informational |
| Confidence | Possible (read in code; GCP behaviour from documentation, not run) |
| Component | caddygee-cli consumers sync, Secret Manager readers |
| Location | `internal/apikeys/gcp.go:155-187` |
| Affects | #11 |
| Attacker | None (robustness) |
| CWE | CWE-754 Improper Check for Unusual or Exceptional Conditions |
| Status | Open |

## Summary
`Readers` and `SetReaders` call `GetIamPolicy` without `OptionsRequestedPolicyVersion(3)` and write the policy back unchanged in version. For a version-1 request GCP does not return conditions on conditional bindings (it rewrites their role names), so `b.Condition != nil` (`gcp.go:161`, `gcp.go:177`) is never true and the "leave conditional bindings alone" logic does not do what it says. Writing a v1 policy over a secret with conditional bindings is expected to be rejected, so the effect is a sync error for that consumer, not silent loss of bindings.

## Details
The etag from `GetIamPolicy` is sent back with `SetIamPolicy` (`p` is reused), so concurrent edits are detected; that part is correct. Other roles' bindings are preserved.

## Reproduction
Not run.

## Impact
Sync fails for secrets that someone has given a time-bound or conditional accessor binding; no privilege change.

## Recommendation
Request version 3 (`.OptionsRequestedPolicyVersion(3)`) and set `p.Version = 3` on write. Regression test against a fake returning a conditional binding.
