# SRV-15: Path ownership uses the object's last write time, so a tenant can take another tenant's paths

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced against a GCS fake that reports timeCreated per generation, as GCS does; not run against real GCS) |
| Component | caddygee-server path ownership |
| Location | `cmd/caddygee-server/ownership.go:171-202`, `ownership.go:320-329`, `main.go:603-622` |
| Affects | release |
| Attacker | tenant with deploy rights |
| CWE | CWE-367 Time-of-check Time-of-use Race Condition |
| Status | Fixed on release (each claim's time is recorded in the fragment object's caddygee-claimed-at metadata, carried forward on redeploy, and ownership is decided per claim from it, not from timeCreated) |

## Summary
This bypasses the SRV-02 fix. When two stored fragments claim the same path, the one whose object is older wins (`planFragments`). The age is `ObjectAttrs.Created`, and GCS gives every overwrite a new generation with a new `timeCreated`. The code assumes the opposite ("A redeploy keeps the object's age", `main.go:612`). A tenant can store a fragment claiming another tenant's paths, and the owner's next routine redeploy hands the paths to the attacker everywhere.

## Details
1. Project B has had `b/old.caddyfile` stored for a while. Project A last wrote `a/orders.caddyfile` after that.
2. B POSTs new content to `b/old` claiming `/orders/*`. `buildMergedCaddyfile` keeps B's stored `created` (older than A's), so B wins, A goes to `plan.rejected`, and the deploy returns 200. GCS now reports B's `timeCreated` as now.
3. On the next sync, B's object is the newest, so A wins again everywhere. B's fragment stays in the bucket, dropped.
4. A redeploys `orders`. On that instance A's stored `created` is older than B's, so the deploy succeeds. GCS now reports A's object as newest. On the next sync, every instance serves B's `/orders` and drops A's, with no error to A. A's next deploy is refused with 409 ("overlaps /orders, which another project already routes").

The existing test fake returns no `timeCreated`, so every fragment ties and order falls back to object name. That's why the ownership tests pass.

## Reproduction
`TestSecurity_SRV15_RedeployCannotTakeAnotherProjectsPaths` uses `srv2GCS`, which sets `timeCreated` per generation. With `CADDYGEE_SECURITY_RUN_OPEN=1`:
```
b-proj redeployed an old object with a fragment claiming /orders, which a-proj owns, and /deploy returned 200
after a-proj redeployed and the instance synced, a-proj's /orders fragment is no longer served; b-proj owns /orders
```

## Impact
Any tenant with one long-lived fragment can take over another tenant's routes once that tenant redeploys, and keep them. It then receives the victim's traffic, credentials and API keys. Only `CADDYGEE_PATH_OWNERS` entries are safe.

## Recommendation
Record ownership explicitly instead of deriving it from object metadata: write a claims object (or custom metadata set once on first claim) under the deploy lock, and reject any deploy whose claims overlap another project's recorded claims. Release claims only when the owner deletes its fragment. Make the test GCS fake report `timeCreated` per generation, so ownership tests run against GCS's real behaviour.
