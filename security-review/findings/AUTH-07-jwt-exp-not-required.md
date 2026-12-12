# AUTH-07: verify_jwt accepts tokens with no `exp`, or with a non-numeric `exp` or `nbf`

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `verify_jwt` |
| Location | `modules/apigeecompat/verify_jwt.go:144-163` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Holder of a token the trusted issuer signed without `exp` or with an `exp` that isn't a number |
| CWE | CWE-613 Insufficient Session Expiration |
| Status | Open |

## Summary
`exp` and `nbf` are enforced only when they are present and decode as `float64`. A token with no `exp` never expires. A string `exp` such as `"1"` is ignored. The claims aren't checked through go-jose's `jwt.Expected`/`ValidateWithLeeway`, so there is also no consistent leeway handling.

## Details
`verify_jwt.go:154-162` has a type switch with only a `float64` case, and no `default` case that rejects other types. The `nbf` check at `:145-152` has the same pattern.

## Reproduction
`scratchpad/review-AUTH/wt/modules/apigeecompat/zz_auth_jwt_poc_test.go` `TestPOCJWTClaims`, using a correct key, issuer and audience:

```text
no exp: 200
exp as string "1" (1970): 200
exp numeric past: 401
HS256 confusion: 401
alg none: 401
```

Algorithm confusion and `alg: none` are correctly rejected: `jwt.ParseSigned` is limited to the configured algorithm, and only RSA keys are accepted.

## Impact
Long-lived or replayed tokens stay valid when an issuer leaves out `exp`, through misconfiguration or for service tokens. The token still has to be signed by the trusted key, so the severity is low.

## Recommendation
- Decode into `jwt.Claims` and call `ValidateWithLeeway(jwt.Expected{Time: now}, leeway)`.
- Require `exp` by default, and reject non-numeric time claims.
- Regression test: a token with no `exp`, and a token with a string `exp`, both get 401.
