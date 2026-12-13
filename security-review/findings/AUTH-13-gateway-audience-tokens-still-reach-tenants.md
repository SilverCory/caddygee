# AUTH-13: Callers' gateway-audience ID tokens still reach tenant code, because stripping them is up to the tenant (AUTH-11 bypass)

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | `verify_google_idtoken`, caddygee-server fragment policy and `/deploy` audience |
| Location | `modules/apigeecompat/verify_google_idtoken.go:159-161`; `cmd/caddygee-server/fragment_policy.go:400-405`; `cmd/caddygee-server/main.go:537` |
| Affects | release |
| Attacker | Tenant with deploy rights |
| CWE | CWE-294 Authentication Bypass by Capture-replay |
| Status | Open |

## Summary
The AUTH-11 fix removes `Authorization` after `verify_google_idtoken` verifies it, and the fragment policy forbids `forward_token`. The tenant, who is the attacker in AUTH-11, writes the route, so it decides whether that removal does anything. `/deploy` still accepts the same audience that proxies are told to verify, so a token a caller sends to any tenant's proxy remains a credential for `/deploy` and for every other tenant's proxy using that audience. AUTH-11's second recommendation (a separate `/deploy` audience, and rejecting `verify_google_idtoken` for it) wasn't implemented.

## Details
- `verify_google_idtoken.go:159-161` deletes the header only after it runs. Any handler placed before it can copy the header first. The fragment policy allows `headers` (`request_header`), `assign_message` and placeholders such as `{http.request.header.Authorization}`.
- A tenant can also leave `verify_google_idtoken` out: `reverse_proxy` forwards `Authorization` unchanged.
- The fragment policy doesn't compare a `verify_google_idtoken` audience with `CADDYGEE_AUDIENCE`, and doesn't treat these audiences as owned claims (unlike `google_auth` audiences). Two projects can verify the same audience.
- `docs/policies.md` (VerifyGoogleIDToken section) says "the upstream never receives it", and gives the gateway as the audience.

## Reproduction
- `TestSecurity_AUTH13_CallerGatewayTokenNeverReachesUpstream` (`integration/security_auth2_test.go`) deploys:
  ```caddyfile
  route /harvest/* {
  	request_header X-Copy "{http.request.header.Authorization}"
  	verify_google_idtoken {
  		audience http://test-audience
  		allowed_emails caller@example.com
  		policy_name Check
  	}
  	reverse_proxy <upstream>
  }
  ```
  The deploy returns 200, and the upstream receives `X-Copy: Bearer caller@example.com` (bypass mode stands in for the token).
- `TestSecurity_AUTH13_ProxyCannotVerifyTheDeployAudience` and `TestSecurity_AUTH13_IDTokenAudienceOwnedByOneProject` (`cmd/caddygee-server/security_auth2_test.go`): `/deploy`'s own audience (also with a trailing slash or upper case) is accepted for `verify_google_idtoken`, and a second project can verify the first project's audience.

## Impact
Any tenant collects the gateway-audience ID tokens of every service that calls its proxy. Each is valid for up to an hour:
- at `/deploy`, as the caller's project, when the caller is in `CADDYGEE_ALLOWED_CALLERS`
- on other tenants' `verify_google_idtoken` routes that allowlist the caller

This is AUTH-11's impact, unchanged when the tenant is malicious.

## Recommendation
- Give `/deploy` its own audience that no proxy may verify. Reject a fragment whose `verify_google_idtoken` audience has the origin of `CADDYGEE_AUDIENCE`.
- Treat `verify_google_idtoken` audiences as owned claims, like `google_auth` audiences, so a token minted for one project's proxy is useless on another's.
- Fix the docs: the gateway can't guarantee a tenant's upstream never sees the token, so callers should mint a token per proxy audience.
- Note: `TestDeployRejectsForwardToken`'s control deploys `/deploy`'s audience and must change with the fix.

## Related
[SYS-11](SYS-11-id-token-audiences-first-come.md) covers tenants claiming another service's audience, including the gateway's own, so the gateway mints tokens for it. Fix them together.
