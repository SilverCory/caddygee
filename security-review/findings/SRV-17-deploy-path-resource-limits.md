# SRV-17: The deploy path has no concurrency limit, an unbounded policy cache, and caches transient failures as rejections

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server /deploy, fragment policy, deploy lock |
| Location | `cmd/caddygee-server/main.go:311-322`, `fragment_policy.go:115-125`, `fragment_policy.go:475-517`, `ownership.go:273-306`, `deploy_lock.go:21-27` |
| Affects | release |
| Attacker | tenant with deploy rights |
| CWE | CWE-770 Allocation of Resources Without Limits or Throttling |
| Status | Open |

## Summary
Four problems in the new deploy code, all about resources. Gate 0 runs two `caddy adapt` processes per request before any lock, with no limit. The policy cache keeps every distinct fragment ever checked. A failed `caddy adapt` (timeout, out of memory) is cached as a permanent policy rejection, which also frees the fragment's paths on that instance. `mergeLoadable` can run one `caddy validate` per stored fragment while holding a bucket lock that other instances delete after 2 minutes.

## Details
| Problem | Where | Effect |
|---|---|---|
| No concurrency limit on gate 0 | `handleDeploy` calls `checkFragment` before `s.mu` (`main.go:312`). `evaluateFragment` runs `caddy adapt` twice, the first for the empty site block, which never changes | 16 concurrent deploys run 16 Caddy processes at once. With 1 MiB fragments, that exhausts an instance's memory and CPU |
| Unbounded cache | `policyCache` (`fragment_policy.go:490-495`) keeps every result, including rejections | Memory grows with each distinct POST |
| Transient failure cached as rejection | `adaptJSON` turns any failure, including the 30 s timeout or an OOM kill, into `policyErr("fragment is not a valid Caddyfile")`, which `checkFragment` caches | On that instance, a valid stored fragment is dropped until restart. Its paths are free, so another project's overlapping deploy is accepted there (see SRV-15) |
| Lock outlives its TTL | `mergeLoadable` falls back to N+2 `caddy validate` runs of the whole config when the merged config doesn't load. A 1 MiB fragment of small routes takes about 2 s to adapt and 5 s to validate, and is part of every validation | A deploy with the fallback and many fragments holds the lock past `deployLockTTL` (2 min). Another instance deletes the lock and deploys concurrently, bringing back the SRV-06 race |

## Reproduction
With `CADDYGEE_SECURITY_RUN_OPEN=1`:
```
TestSecurity_SRV17_ConcurrentPolicyChecksBounded:  16 concurrent /deploy requests ran 16 caddy processes at once
TestSecurity_SRV17_PolicyCacheBounded:             policy cache holds 5000 entries after 5000 distinct rejected fragments
TestSecurity_SRV17_TransientAdaptFailureNotCachedAsRejection: a valid fragment stays rejected after one failed `caddy adapt` run
```
Timing on the review machine: a 420 KB fragment of 14,000 routes took 1.1 s to adapt and 2.1 s to validate. The lock TTL case wasn't run.

## Impact
One tenant can take an instance's deploy server down, make other tenants' fragments drop on an instance, and make deploys across instances race again.

## Recommendation
Limit gate 0 with a semaphore (a few concurrent checks per instance) and a per-caller rate limit. Adapt the empty site block once. Use an LRU for the policy cache. Cache only results the policy itself decided, never exec failures. Refresh the deploy lock while it's held (rewrite it with a generation match every 30 s) or abort the deploy before the TTL, and cap fragment size and route count so a validation can't take long.

## Related
[SYS-12](SYS-12-mergeloadable-outlives-deploy-lock.md) measures the lock-TTL overrun: about N+4 validations per deploy with one stale fragment, past the 2-minute TTL at roughly 300 to 400 fragments on one CPU.

## Progress
Partly fixed on `security/review-2` with SRV-16:
- Fragment checks run 4 at a time, and every `caddy adapt` or `validate` shares a per-process limit of 4 with a 30-second timeout. `TestSecurity_SRV17_ConcurrentPolicyChecksBounded` passes when run open.
- The empty-site baseline is adapted once per process.
- A check that times out or is killed is no longer cached as a rejection, and doesn't free the fragment's paths.

Still open:
- the policy cache is unbounded (`TestSecurity_SRV17_PolicyCacheBounded`)
- a `caddy` run that exits with an error is still cached as a rejection (`TestSecurity_SRV17_TransientAdaptFailureNotCachedAsRejection`)
- deploy lock TTL and renewal
