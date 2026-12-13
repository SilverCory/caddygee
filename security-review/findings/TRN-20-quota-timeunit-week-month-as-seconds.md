# TRN-20: Quota `TimeUnit` week, month and second become a window of `Interval` seconds, and `countRef` is ignored

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | Quota mapping (`buildQuotaConfig`) |
| Location | `internal/transpiler/mapper.go:957-974`; `internal/apigee/types.go:380-397` |
| Affects | release |
| Attacker | internet client with a valid key or none (whoever the quota limits) |
| CWE | CWE-770 Allocation of Resources Without Limits or Throttling |
| Status | Open |

## Summary
`buildQuotaConfig` converts `minute`, `hour` and `day` to seconds and passes any other `TimeUnit` through as raw seconds. Apigee also accepts `week` and `month`, so "1000 per 1 month" is emitted as `allow 1000`, `interval 1`: 1000 per second, about 2.6 billion a month. `<Allow countRef>`, `<Interval ref>`, `<TimeUnit ref>`, `<Identifier>` variants and the `type` attribute aren't parsed, so a product-driven limit silently becomes the fallback count for everyone.

## Details
- `mapper.go:960-967`: no case for `week`, `month` or an unknown unit; the default keeps `q.Interval`.
- `types.go:381-397`: `QuotaAllow` has only `count`; `countRef` is dropped. The module supports `limit_ref` and `interval_ref` but the emitter never writes them.
- The same conversion gap is in the runtime product quota (`modules/apigeecompat/verify_api_key.go:453-464`), outside this area.

## Reproduction
`TestSecurity_TRN20_QuotaTimeUnitNotTreatedAsSeconds`:
```text
<Allow count="1000"/><Interval>1</Interval><TimeUnit>month</TimeUnit>  -> emitted "interval 1"
<Allow count="100000" countRef="verifyapikey.VK.apiproduct.developer.quota.limit"/> -> no limit_ref emitted
```
Served with `<Allow count="2"/>` per 1 month, the module is configured with a 1-second window (`interval 1`); the third request within that second got 429. Recovery after the window was not timed.

## Impact
Quotas meant to cap monthly or weekly usage (billing tiers, abuse limits on costly backends) are effectively removed. Per-product limits fall back to one shared static count.

## Recommendation
Convert `week` (604800 s) and `month` (calendar month, or fail if the module can't express it), and fail the transpile on any other unit, on `countRef`/`ref` forms the emitter doesn't write, and on unparsed Quota elements. Fix `quotaIntervalSecs` the same way. Test: `FuzzTRN2QuotaIntervalCoversTimeUnit`.

## Related
[AUTH-18](AUTH-18-product-quota-week-month-as-seconds.md) is the same unit bug in `verify_api_key`'s product quota variables.
