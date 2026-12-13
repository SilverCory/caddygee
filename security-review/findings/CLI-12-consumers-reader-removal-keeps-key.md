# CLI-12: Removing a reader leaves them a working key

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers sync |
| Location | `internal/apikeys/sync.go:283-292`, `internal/apikeys/sync.go:334-371`, `docs/api-keys.md:26` |
| Affects | release |
| Attacker | A former reader of a key secret (a person who left, or a decommissioned service account whose credentials leaked) |
| CWE | CWE-324 Use of a Key Past its Expiration Date |
| Status | Open |

## Summary
When a reader is dropped from a consumer's `readers`, sync only rewrites the secret's IAM binding. The key the removed reader already fetched stays enabled. The docs say "The list replaces the secret's accessors", which reads as revoking access, but the key only changes when someone also raises `rotation`.

## Details
`syncApp` takes the mint path only for a new app, a rotation change, or a missing key or secret (`sync.go:283-290`). A readers-only change falls through to `updateApp`, which keeps `cur.ConsumerKey` (`sync.go:335`) and calls `setReaders` (`sync.go:352`). `setReaders` logs `secret ...: readers [...]` and calls `SetReaders`, with no rotation and no warning.

This also completes CLI-11's attack. When an owner's sync takes over an app another caller pre-created with its own readers, the owner's readers replace them, but the attacker's key stays in use.

## Reproduction
`TestSecurity_CLI12_RemovingAReaderReplacesTheKey` (`internal/apikeys/security_cli2_test.go`): sync `orders/web` with readers `[alice, mallory]`, then with `[alice]`. The output is only `secret apikey_orders_web: readers [user:alice@example.com]`, and `api_keys/<old hash>` stays enabled.

## Impact
Removing someone from `readers` doesn't stop them calling the API. Operators who remove a reader after an incident think access is gone when it isn't.

## Recommendation
When sync removes any member from a secret's readers, either mint a new key and revoke the old one, or refuse the change ("readers removed; raise rotation to replace the key") until `rotation` is raised in the same change. Update the `readers` row in the docs. The test above accepts either.
