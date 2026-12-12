# CLI-07: Readers validation accepts public and wildcard principal sets

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) for the CLI accepting them; Possible for GCP accepting `principalSet://goog/public:all` on a secret |
| Component | caddygee-cli consumers validate/sync |
| Location | `internal/apikeys/config.go:31`, `internal/apikeys/config.go:149-153` |
| Affects | #11 |
| Attacker | Author of a consumers file (or a mistaken reviewer approving it) |
| CWE | CWE-20 Improper Input Validation |
| Status | Open |

## Summary
`memberRE` only checks the prefix (`user|serviceAccount|group|domain|principal|principalSet:` then `\S+`). It rejects `allUsers`/`allAuthenticatedUsers`, but accepts `principalSet://goog/public:all`, whole-domain `domain:gmail.com`, and whole workload identity pools (`principalSet://.../workloadIdentityPools/<pool>/*`), any of which could hand an API key to far more identities than intended.

## Details
Output of `TestPoC_ReaderValidation` (scratch worktree):
```text
"allUsers"                                   accepted=false
"allAuthenticatedUsers"                      accepted=false
"principalSet://goog/public:all"             accepted=true
"domain:gmail.com"                           accepted=true
"principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/gh/*" accepted=true
```
A pool-wide `principalSet` on a CI pool without an attribute condition covers every repository that can mint a token into it.

## Reproduction
As above; I did not call Secret Manager, so whether GCP accepts `public:all` in a secret's allow policy is unverified (org policy `iam.allowedPolicyMemberDomains` may also block it).

## Impact
A consumers file can make a key world-readable or readable by a large population, with no warning in `validate`.

## Recommendation
Allow only `user:`, `serviceAccount:`, `group:` and single-subject `principal://` by default; reject `domain:`, any `principalSet:` and anything containing `public:` or ending in `/*` unless an explicit opt-in flag is set. Regression test: table test asserting rejection of each broad form.
