# AUTH-18: Product quotas per week or month are published to flow variables as a window of seconds

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `verify_api_key` quota flow variables |
| Location | `modules/apigeecompat/verify_api_key.go:270-275`, `:453-464`; `cmd/caddygee-server/apikeys.go:478` |
| Affects | release |
| Attacker | Internet client with a valid key for a product whose quota unit is week or month |
| CWE | CWE-770 Allocation of Resources Without Limits or Throttling |
| Status | Open |

## Summary
`quotaIntervalSecs` converts minute, hour and day, and returns the bare interval for anything else. Apigee's `week` and `month`, and any misspelt unit, become that many seconds. A product quota of 1000 per month sets `verifyapikey.<policy>.apiproduct.developer.quota.interval` to `1`, so a `quota` reading it with `interval_ref` allows 1000 requests per second. TRN-20 is the same bug in the transpiled Quota policy.

## Details
- `verify_api_key.go:453-464`: the `default` case returns `interval`.
- The admin API stores `quota_timeunit` unvalidated (`apikeys.go:478`). `consumers sync` only accepts minute, hour and day, so its products aren't affected.
- The transpiler doesn't emit `interval_ref` today, so only hand-written `quota` blocks consume these variables.

## Reproduction
`TestSecurity_AUTH18_ProductQuotaWeekAndMonthAreNotSeconds` (`modules/apigeecompat/security_auth2_test.go`): `quotaIntervalSecs(1, "week")` and `quotaIntervalSecs(1, "month")` both return `1`.

## Impact
Product quotas with week or month units are enforced per second, roughly 600,000 to 2.6 million times looser than configured.

## Recommendation
Convert `second`, `week` and `month` as well (a month as a calendar month, or at least 30 days), and reject unknown units in the admin API and in `verify_api_key` instead of treating them as seconds. Fix together with TRN-20.

## Related
[TRN-20](TRN-20-quota-timeunit-week-month-as-seconds.md) is the same unit bug in the transpiled Quota policy.
