# POL-14: Spike arrest and in-memory quota are per instance and reset on every deploy by any tenant

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | spike_arrest, quota (in-memory mode) |
| Location | `modules/apigeecompat/spike_arrest.go:27-39`, `76-77`, `89-121`; `quota.go:109-111` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client; tenant with deploy rights |
| CWE | CWE-799 Improper Control of Interaction Frequency |
| Status | Open |

## Summary
State lives in the handler struct. Each Cloud Run instance has its own bucket, so the effective limit is the configured rate times the instance count. Every Caddy `/load` provisions new handler instances with full buckets, and any tenant's `/deploy` triggers a load of the whole merged config, so a tenant can reset every other tenant's spike arrest and in-memory quotas at will.

## Details
- `spike_arrest` has no identifier: one bucket per policy, so one client can use the whole allowance and lock out all others on that proxy (matches Apigee without `<Identifier>`, but there is no identifier option at all).
- Apigee smooths `30ps` to one request per ~33 ms; this implementation allows a full burst of 30 at once.
- In-memory quota mode has the same reset-on-reload and per-instance behaviour.

## Reproduction
Not run.

## Impact
Rate limits are weaker than configured on a scaled-out service and can be reset by any deploy. DoS of one proxy by a single client exhausting its bucket.

## Recommendation
Document spike arrest as per-instance. Add an `identifier_ref` option and smooth the rate (bucket size 1 or a configurable burst). Preserve counters across reloads with a package-level store keyed by a stable policy ID (Caddy's `caddy.UsagePool`). Test: provisioning a second instance of the same policy keeps the token count.
