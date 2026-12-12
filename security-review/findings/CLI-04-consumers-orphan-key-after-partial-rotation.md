# CLI-04: A rotation that fails after storing the new key leaves an enabled key that later rotations never revoke

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers sync |
| Location | `internal/apikeys/sync.go:264-286`, `internal/apikeys/sync.go:328-351` |
| Affects | #11 |
| Attacker | Anyone holding a key minted by a failed sync run (a consumer that fetched `latest` in the window, or anyone it leaked to) |
| CWE | CWE-459 Incomplete Cleanup |
| Status | Open |

## Summary
Minting writes the secret version, then `api_keys/<hash>` (enabled), then the app's `consumer_key`. If the app write fails, the new key is already live and is the secret's `latest` version, but the app still points at the old hash. The next run mints a third key and revokes only the hash the app points to, so the second key stays enabled for that app indefinitely: rotation and prune never find it, and it comes back to life if the consumer is ever re-created with the same name.

## Details
```go
if err := s.store.SetKey(ctx, hash, Key{AppID: id, Enabled: c.Enabled}); err != nil { ... }  // sync.go:274
want.ConsumerKey = hash
if err := s.store.SetApp(ctx, id, want); err != nil {                                         // sync.go:278
    return fmt.Errorf("app %s: %w", id, err)    // new key left enabled, untracked
}
```
Revocation only ever deletes `cur.ConsumerKey` (`sync.go:281-285`) or `app.ConsumerKey` (`sync.go:337-341`). Nothing records earlier hashes. The code comment at `sync.go:268-269` covers the secret-before-Firestore ordering (which is correct: no unreadable key is ever enabled), but not this case.

`enabled: false` still blocks the orphan, because the gateway checks `app.status == "approved"` (`modules/apigeecompat/verify_api_key.go:174` on #10), so the orphan works exactly when the app is approved.

## Reproduction
`TestPoC_PartialRotationLeavesOrphanEnabledKey` (scratch worktree): create; rotate 1 -> 2 with `SetApp` failing; rotate again successfully; then remove the consumer and prune. Leftover after all of that:
```text
leftover key 9149507d39c4 {AppID:orders_web-app Enabled:true}
```
While the app existed and was approved, that key validated. After the prune it is inert only until an app `orders_web-app` exists again.

## Impact
A key that was handed out (it was `latest` in the secret between the failed and the next run) survives every later rotation, which defeats rotating in response to a leak. Requires a partial Firestore failure, so Low.

## Recommendation
On any failure after `SetKey`, delete the new key document (best effort) before returning. More robustly, keep a list of every hash minted for the app (e.g. `key_hashes` on the app, or query `api_keys` where `app_id == id`) and on rotation/prune revoke all except the current one. Regression test: fail `SetApp` mid-rotation, re-run, and assert only one `api_keys` document references the app.
