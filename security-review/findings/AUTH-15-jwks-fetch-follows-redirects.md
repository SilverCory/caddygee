# AUTH-15: The JWKS fetch follows redirects to any address, bypassing the deploy-time `jwks_uri` check

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `verify_jwt` |
| Location | `modules/apigeecompat/verify_jwt.go:102`, `:229` |
| Affects | release |
| Attacker | Tenant with deploy rights, or whoever controls the JWKS host or an open redirect on it |
| CWE | CWE-918 Server-Side Request Forgery |
| Status | Fixed on release (the JWKS client refuses every redirect, and connects through the dial guard) |

## Summary
The fragment policy checks `jwks_uri` at deploy time with the same rules as upstreams (no loopback, link-local or private addresses). The module fetches it with a plain `http.Client`, which follows up to 10 redirects to any scheme and host. A JWKS URL that redirects makes the gateway send GET requests to addresses the policy forbids, and can downgrade an `https` JWKS URL to `http`. This is POL-18 for `verify_jwt`. AUTH-06 covers status, size and locking, not redirects.

## Details
`Provision` sets `v.jwksClient = &http.Client{Timeout: 10 * time.Second}` (`:102`) with no `CheckRedirect`. `fetchJWKSKey` calls `v.jwksClient.Get(v.JWKSURI)` (`:229`). The address is also resolved again at fetch time, so DNS rebinding passes the deploy check.

## Reproduction
`TestSecurity_AUTH15_JWKSFetchDoesNotFollowRedirects` (`modules/apigeecompat/security_auth2_test.go`): the JWKS URL answers `302` to a second server's `/computeMetadata/v1/`. The gateway fetched it, used its keys and accepted the token with 200.

## Impact
Blind GET requests from the gateway to internal addresses. The response is only parsed as a key set, so content isn't returned. The metadata server needs a header the fetch doesn't send. A redirect to `http` lets a network attacker supply signing keys.

## Recommendation
Set `CheckRedirect` to refuse redirects (or only same-host `https`), and dial through a resolver check that rejects internal addresses at connect time. Share that client with `service_callout` (POL-18).
