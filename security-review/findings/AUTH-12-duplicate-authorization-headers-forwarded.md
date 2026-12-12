# AUTH-12: Only the first Authorization header is verified, but every Authorization header is forwarded upstream

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | `verify_jwt`, `verify_google_idtoken` (and `verify_api_key` for its key header) |
| Location | `modules/apigeecompat/verify_jwt.go:288-294` (`extractBearer`, `r.Header.Get`); `verify_api_key.go:216-220` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Unauthenticated internet client holding any valid low-privilege token |
| CWE | CWE-444 Inconsistent Interpretation of HTTP Requests |
| Status | Fixed on release (verify_jwt, verify_google_idtoken and verify_api_key reject a request carrying more than one credential value with 401) |

## Summary
`extractBearer` reads `r.Header.Get("Authorization")`, which is only the first value. A client can send two `Authorization` headers: a valid low-privilege token first, then a forged token with the claims it wants. The gateway verifies the first and forwards both. Backends often trust claims from the gateway-verified JWT without checking the signature again. Some read the last value, or the comma-joined value. Such a backend acts on the forged claims. Apigee joins duplicate headers into one value, which then fails verification, so this is more permissive than Apigee.

## Details
- `verify_jwt.go:289`: `auth := r.Header.Get("Authorization")`. `verify_google_idtoken` uses the same `extractBearer`.
- Neither module rejects multiple values or strips the extra ones before calling `next`.
- `verify_api_key` reads `r.Header.Get(headerName)` in the same way. A second `X-Api-Key` value reaches the upstream unchecked.

## Reproduction
- Unit: `TestSecurity_AUTH12_DuplicateAuthorizationHeadersAreNotForwarded` in `modules/apigeecompat/security_auth_test.go`. With the headers `Bearer <valid>` and `Bearer <signed by another key, sub=admin>`, `verify_jwt` and `verify_google_idtoken` both called next with 2 `Authorization` values.
- Real Caddy (`verify_google_idtoken` + `reverse_proxy` to an echo upstream, using the bypass env only to stand in for a valid token):
  ```text
  upstream saw Authorization=Bearer allowed@example.com,Bearer forged-admin-token
  ```

## Impact
Privilege escalation on any backend that trusts gateway-verified identity from the forwarded header without re-verifying it, and picks a value other than the first. A tenant can't fix this in its fragment.

## Recommendation
- In `verify_jwt`, `verify_google_idtoken` and `verify_api_key`, reject the request (401) when the credential header has more than one value or contains a comma-joined list.
- Or, after verification, set the header to the single verified value.
- Regression test: the unit test above. A request with two `Authorization` values either gets 401, or reaches next with only the verified value.
