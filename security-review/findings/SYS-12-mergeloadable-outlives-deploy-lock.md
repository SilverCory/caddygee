# SYS-12: One stale fragment makes every deploy and sync validate the config once per stored fragment, under a deploy lock that expires after two minutes

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (growth reproduced; lock expiry estimated from timings) |
| Component | caddygee-server `mergeLoadable`, deploy lock, sync |
| Location | `cmd/caddygee-server/ownership.go:273-306`, `cmd/caddygee-server/deploy_lock.go:24,48-52`, `cmd/caddygee-server/sync.go:62-95` |
| Affects | release |
| Attacker | None needed; any tenant can raise the fragment count |
| CWE | CWE-400 Uncontrolled Resource Consumption; CWE-367 TOCTOU Race Condition |
| Status | Open |

## Summary
When the merged config doesn't load, `mergeLoadable` adds fragments one at a time and runs `caddy validate` on each growing config. A single stored fragment that the current release can't provision (the upgrade case `mergeLoadable` exists for) makes every deploy run about N+4 validations of configs up to N fragments, while holding `s.mu` and the bucket lock. Validation cost grows with config size, so the work is quadratic. The lock has a fixed 2-minute TTL with no renewal, after which another instance deletes it and deploys concurrently, which reopens SRV-06's interleaving. Every instance's sync repeats the loop after each deploy, blocking `/deploy` on that instance meanwhile.

## Details
Measured `caddy validate` on one CPU with transpiler-shaped fragments: 131 ms at 50 fragments, 356 ms at 200, 612 ms at 400, about 80 ms + 1.3 ms per fragment. The trial loop therefore costs about 0.08·N + 0.00065·N² seconds: about 80 s at 300 fragments and 135 s at 400, past `deployLockTTL`. Nothing limits how many fragments a tenant stores. The deploy's own request has no server timeout (SRV-08).

## Reproduction
`TestSecurity_SYS12_DeployWorkUnderLockDoesNotGrowWithBucket` (`cmd/caddygee-server/security_sys2_test.go`) stores N trivial fragments plus one `verify_api_key` without `base_path` (valid before AUTH-02, no longer provisionable), deploys one fragment, and counts validations: 9 with 5 stored fragments, 29 with 25.

## Impact
After an upgrade with one stale fragment, deploys on a large gateway take minutes, time out or fail with "another deploy is in progress", and beyond the TTL two deploys can interleave and both be stored. Availability and integrity of deploys, not of request routing.

## Recommendation
Cache loadability per fragment hash and release, and find failing fragments by validating each one alone inside its wrapper (or bisecting) instead of growing the config one fragment at a time. Renew the lock while working, or abort before the TTL, and check the lock generation before writing. Limit fragments per project. Keep the test.

## Related
[SRV-17](SRV-17-deploy-path-resource-limits.md) names the same lock-TTL overrun among other deploy-path limits; this finding measures it.

## Progress
Partly fixed on `security/review-2` with SRV-16. `mergeLoadable` finds unloadable fragments by halving the set (about 2·k·log2 n validations for k bad fragments) and reuses its result while the served fragments are unchanged. `TestSecurity_SYS12_DeployWorkUnderLockDoesNotGrowWithBucket` passes when run open: 9 validations with 5 fragments, 13 with 25. Still open: renewing the deploy lock, or checking the bucket generation before writing, and a per-project fragment limit.
