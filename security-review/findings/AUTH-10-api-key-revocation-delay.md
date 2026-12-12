# AUTH-10: Revoked keys, apps and product changes keep working for up to 5 minutes on each instance

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `verify_api_key` caches |
| Location | `modules/apigeecompat/verify_api_key.go:115-117` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Holder of a leaked key after it is revoked |
| CWE | CWE-613 Insufficient Session Expiration |
| Status | Open |

## Summary
Key, app and product lookups are cached for a fixed 5 minutes, separately in each policy instance and each Cloud Run instance. There is no invalidation. Disabling a key, revoking an app (`/apps/{id}/revoke`) or narrowing a product's `base_paths` takes effect only once every instance's entry has expired. A negative entry likewise delays a newly created key. The #11 docs mention the delay, but the admin API's revoke response doesn't.

## Reproduction
Against the emulator: `root-key` was accepted, then rewritten to `enabled: false`. An immediate request still returned `upstream saw /x [200]`.

## Impact
When responding to a leaked key, the attacker keeps up to 5 minutes of access, multiplied across instances that cached the key at different times.

## Recommendation
- Shorten the positive TTL (for example 30–60 s), or make it configurable.
- Have the revoke path write a `revoked_at` marker that the gateway polls, or delete the key document and rely on a short negative TTL.
- State the delay in the revoke API response.
