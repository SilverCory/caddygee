# AUTH-04: Random API keys grow the verify_api_key cache without bound and each costs a Firestore read

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | `verify_api_key`, `ttlCache` |
| Location | `modules/apigeecompat/verify_api_key.go:238-257`; `modules/apigeecompat/ttl_cache.go:38-60` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Unauthenticated internet client |
| CWE | CWE-770 Allocation of Resources Without Limits or Throttling |
| Status | Fixed on release (API key, app, developer and product caches are LRU-bounded; not-found entries live 10s in their own smaller budget) |

## Summary
Every unknown key causes one Firestore `Get` and inserts a negative entry into `keyCache`. `ttlCache` evicts an entry only when the same key is looked up again after it expires. Random keys are never looked up again, so their entries stay until the next config reload. Each entry takes about 200 bytes of heap.

## Details
- `lookupKey` (`verify_api_key.go:245-247`): on `NotFound`, `v.keyCache.Set(cacheKey, nil)`.
- `ttlCache.Get` (`ttl_cache.go:45-50`) deletes an entry only when that key is read. There is no size cap or background sweep.
- No rate limiting runs before the lookup. In the transpiled order, `spike_arrest` or `quota` usually run after `VerifyAPIKey`.

## Reproduction
`scratchpad/review-AUTH/merged/modules/apigeecompat/zz_auth_poc_test.go`:

```text
1000000 negative entries: heap +188 MiB (197 bytes/entry), map len 1000000
```

## Impact
Memory exhaustion on Cloud Run instances, which are sized in hundreds of MiB, takes down every tenant's routes on that instance. There is also a Firestore read-cost amplification of one read per request with a random key. Any proxy with a `VerifyAPIKey` step is enough.

## Recommendation
- Use a bounded LRU with TTL (for example `hashicorp/golang-lru/v2/expirable`) for all three caches, or add a periodic sweep plus a hard size cap.
- Optionally reject keys that don't match the issued format (length or alphabet) before hashing and lookup.
- Regression test: inserting more than the cap leaves `len(entries)` at or below the cap.
