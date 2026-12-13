# AUTH-16: The unknown-API-key cache budget is per `verify_api_key` policy, so memory any client can fill grows with the number of policies

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `verify_api_key` caches (`ttl_cache.go`) |
| Location | `modules/apigeecompat/verify_api_key.go:138-143`; `modules/apigeecompat/ttl_cache.go:9-18` |
| Affects | release |
| Attacker | Unauthenticated internet client; a tenant can raise the ceiling by deploying more policies |
| CWE | CWE-770 Allocation of Resources Without Limits or Throttling |
| Status | Open |

## Summary
The AUTH-04 fix bounds each cache at 10,000 found and 4,096 not-found entries. Every `verify_api_key` instance gets its own four caches. Random keys fill an instance's not-found budget at about 213 bytes per entry, or 0.87 MiB per policy. Nothing bounds the total, and expired entries are never swept, only displaced.

## Details
- `Provision` creates `keyCache`, `appCache`, `devCache` and `productCache` per instance (`verify_api_key.go:138-143`).
- Each transpiled VerifyAPIKey step is one instance. A tenant can add thousands in one 1 MiB fragment, and deploy any number of fragments.
- Not-found entries from random keys are created by any client: one request per entry, which is also one Firestore read.

## Reproduction
`TestSecurity_AUTH16_UnknownKeyCacheIsBoundedAcrossPolicies` (`modules/apigeecompat/security_auth2_test.go`, needs the Firestore emulator) loads 40 policies in a real Caddy config and fills each one's key cache with unknown keys: 163,840 entries, about 33 MiB. A heap measurement gave 873,246 bytes per full not-found cache.

## Impact
With hundreds of policies on a gateway, an attacker who sends 4,096 random keys to each route holds hundreds of MiB per Cloud Run instance until the next config load, enough to push small instances into OOM for every tenant. It also costs one Firestore read per request.

## Recommendation
Share the key, app, developer and product caches across all `verify_api_key` instances (for example, owned by the `firestore_app`, keyed by collection and document ID), with one global budget. Optionally reject keys that don't match the issued format before any lookup.
