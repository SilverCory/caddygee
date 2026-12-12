# CLI-10: `consumers sync` deletes and re-points whatever secret and key a managed app document names

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers sync |
| Location | `internal/apikeys/sync.go:289-298`, `internal/apikeys/sync.go:328-351` |
| Affects | #11 |
| Attacker | Anyone who can write a document in the `apps` collection (another pipeline with `roles/datastore.user`, or any Firestore writer) |
| CWE | CWE-441 Unintended Proxy or Intermediary ('Confused Deputy') |
| Status | Open |

## Summary
Sync takes the secret to delete and the key to revoke or re-point from the `secret` and `consumer_key` fields of the app document, instead of deriving them from the app ID. A planted or edited managed app document makes the sync identity delete an arbitrary secret (within its IAM grant), delete another app's key, or rewrite another app's `api_keys` entry so that key now belongs to this app and its product.

## Details
- Prune: `s.store.DeleteKey(ctx, app.ConsumerKey)` and `s.secrets.Delete(ctx, app.Secret)` (`sync.go:337-346`), with both values read from Firestore.
- Update: when the key named by `cur.ConsumerKey` has a different `app_id`, `updateApp` rewrites it: `SetKey(ctx, cur.ConsumerKey, Key{AppID: id, ...})` (`sync.go:291-296`). A `consumer_key` pointing at another app's hash moves that key holder onto this app's product.

`SecretID(id)` already gives the only legitimate secret name, and a key the app owns always has `app_id == id`.

## Reproduction
Pending tests in `security-review/_pending-tests/feat-consumers-sync/internal/apikeys/security_cli_test.go`:
- `TestSecurity_CLI10_PruneOnlyDeletesTheAppsOwnSecretAndKey`: a managed app `orders_old` with `secret: db-password` and `consumer_key` set to another app's hash. A prune deletes `db-password` and the other app's key.
- `TestSecurity_CLI10_SyncDoesNotRepointAnotherAppsKey`: a managed app `orders_web` whose `consumer_key` is `payments_mobile`'s hash. A sync rewrites that key's `app_id` to `orders_web`.

Both fail when run with `CADDYGEE_SECURITY_RUN_OPEN=1`.

## Impact
This turns Firestore write access into Secret Manager deletion done by the sync identity. With the documented `apikey_` condition that is limited to key secrets; with a broader grant it reaches any secret in the project. It also allows silent re-assignment of another app's key. Firestore write already allows much of this directly, so the severity is Low.

## Recommendation
Delete `SecretID(id)` rather than `app.Secret`. Only revoke or update a key whose stored `app_id` equals `id`, and treat a mismatch as an error. Both tests above guard this.
