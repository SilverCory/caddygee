# AUTH-11: Callers' gateway-audience ID tokens are forwarded to tenant upstreams, which can replay them against /deploy and other proxies

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | `verify_google_idtoken` |
| Location | `modules/apigeecompat/verify_google_idtoken.go:83-125` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Tenant with deploy rights, through its own upstream |
| CWE | CWE-294 Authentication Bypass by Capture-replay |
| Status | Fixed on release (verify_google_idtoken removes the Authorization header after verifying it unless forward_token is set) |

## Summary
`verify_google_idtoken` checks the caller's bearer token and then passes the request on with the token still in `Authorization`. `reverse_proxy` forwards that header to the tenant's backend. The documented audience for both `verify_google_idtoken` and the deploy server (`CADDYGEE_AUDIENCE`) is the gateway's public URL. So a token a service sends to tenant A's proxy is a bearer credential for the gateway itself. A's backend can replay it, for up to an hour, against:
- `/deploy`, as that caller's project
- the API key admin API
- other tenants' `verify_google_idtoken` routes that allowlist the caller

## Details
- `ServeHTTP` never removes the `Authorization` header after verifying it (`verify_google_idtoken.go:113-124`).
- The docs give the same audience for both:
  - `docs/policies.md:302` says `<Audience>` is "usually this service's Cloud Run URL".
  - `docs/infrastructure.md:47` says `CADDYGEE_AUDIENCE` "must match the public service URL".
- The deploy server identifies the tenant by the token's service account email (`verifyIDToken`). Any token for that audience works there.

## Reproduction
`TestSecurity_AUTH11_VerifiedIDTokenIsNotForwardedUpstream` in `modules/apigeecompat/verify_google_idtoken_internal_test.go`. The next handler, which stands in for `reverse_proxy`, received `Bearer caller-id-token` unchanged.

A real-Caddy check with `verify_google_idtoken` and `reverse_proxy` showed the upstream receiving the header. It was run with `CADDYGEE_BYPASS_IDTOKEN=1`, only so the gateway would accept a stand-in token; see AUTH-12.

## Impact
Any service that calls a tenant's proxy hands that tenant a token which authenticates as the caller to the gateway. If the caller's service account can deploy (allowed by default when `CADDYGEE_ALLOWED_CALLERS` is unset), the tenant can deploy fragments under the caller's project. It can also call other tenants' proxies as the caller.

## Recommendation
- After successful verification, remove the inbound `Authorization` header by default. Add an explicit `forward_token` option for backends that need it.
- Give `/deploy` and the admin API an audience that proxies can't use. Reject a `verify_google_idtoken` audience equal to `CADDYGEE_AUDIENCE` at deploy time.
- Regression test: the test above (no inbound token reaches the next handler), and a deploy-gate test rejecting `audience == CADDYGEE_AUDIENCE`.
