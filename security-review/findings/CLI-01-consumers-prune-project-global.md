# CLI-01: `consumers sync --prune` deletes every other pipeline's apps, keys, secrets and products in the project

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers sync |
| Location | `internal/apikeys/sync.go:138-155`, `internal/apikeys/gcp.go:55-73`, `internal/apikeys/sync.go:328-366` |
| Affects | #11 |
| Attacker | Any second pipeline or tenant running `consumers sync --prune` against the gateway's Firestore project (no malice needed) |
| CWE | CWE-284 Improper Access Control |
| Status | Fixed on feat/consumers-sync (prune only removes the owner project's documents) |

## Summary
Sync's prune set is "every document in the project with `managed_by: caddygee-cli consumers`", not "every document this run's `--dir` owns". Any run with `--prune` from a repo that holds only some of the gateway's proxies deletes every other repo's managed apps, their `api_keys` entries, their Secret Manager secrets (irreversibly), and their products. On a gateway shared by tenants, one tenant's pipeline wipes every other tenant's consumer keys.

## Details
`run` lists all managed apps and products in the database and removes those this run did not name:

```go
apps, err := s.store.ManagedApps(ctx)            // sync.go:138
for _, id := range sortedKeys(apps) {
    if !wantApps[id] { report(s.removeApp(ctx, id, apps[id])) }
```

`ManagedApps` is `Where("managed_by", "==", ManagedBy)` over the whole `apps` collection (`gcp.go:57`). There is no owner, project, repo or `--dir` scope in the marker (`sync.go:18`), so all runs look identical. `removeApp` deletes the key, then `secrets.Delete` (`sync.go:343`), which in Secret Manager destroys every version with no recovery.

Compare `deploy --prune`, which the server scopes to the caller's project and which is documented as dangerous with several branches (`docs/deploying-a-proxy.md:80`). `docs/api-keys.md` has no equivalent warning and no ownership concept.

## Reproduction
Unit test against the PR's fakes (`internal/apikeys/poc_review_test.go` in a scratch worktree, `TestPoC_PruneDeletesOtherPipelinesConsumers`):

1. Sync `payments` with consumer `web` (tenant B).
2. Sync only `orders` with consumer `web` and `Prune: true` (tenant A).

Output:
```text
product orders: create, base paths [/orders]
app orders_web: create, mint key into secret apikey_orders_web
secret apikey_orders_web: readers [serviceAccount:a@a.iam.gserviceaccount.com]
app payments_web: remove, with its key and secret apikey_payments_web
product payments: remove
```
B's app, key, secret and product are gone.

## Impact
Every API key managed by other pipelines stops working (after the 5-minute cache), and their secrets are permanently deleted, so consumers must be re-issued new keys once the owning pipeline re-runs. Precondition: more than one repo or pipeline syncs into the same Firestore project, which is the shared-gateway model. A tenant with the required `roles/datastore.user` can do this deliberately too, but the CLI makes the accidental case the default.

## Recommendation
Scope managed documents to an owner: write `managed_by` plus an `owner` (e.g. a required `--owner` flag, or the caller's project ID) and only list/prune documents with the same owner; label secrets with the same owner and check it before delete. Alternatively refuse `--prune` unless an explicit owner is set. Document the hazard next to `--prune`. Regression test: two syncs with different owners, the second with `Prune: true`, must leave the first owner's app, key, secret and product untouched.
