# AUTH-03: VerifyJWT `<Audience ref>`, `<Issuer ref>`, `<Subject>` and `<AdditionalClaims>` are silently dropped, leaving the policy more permissive than Apigee

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | Transpiler VerifyJWT mapping, `verify_jwt` |
| Location | `internal/apigee/types.go:237-242`; `internal/transpiler/mapper.go:678-689` (`buildVerifyJWTConfig`); `modules/apigeecompat/verify_jwt.go:127-143` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Internet client holding any token signed by the same key or JWKS (for example a token issued for a different API by a shared identity provider) |
| CWE | CWE-1025 Comparison Using Wrong Factors / CWE-287 Improper Authentication |
| Status | Fixed on release (verify_jwt enforces ref Issuer and Audience, Subject and AdditionalClaims; any other VerifyJWT element or attribute fails the transpile) |

## Summary
The Apigee VerifyJWT struct parses only the text of `<Algorithm>`, `<PublicKey>`, `<Issuer>` and `<Audience>`. Apigee also accepts `<Audience ref="var"/>` and `<Issuer ref="var"/>`, and supports `<Subject>`, `<AdditionalClaims>`, `<TimeAllowance>` and `<Source>`. The transpiler drops all of these without a warning. `verify_jwt` then skips the issuer and audience checks because their values are empty.

## Details
- `types.go:240-241`: `Issuer string \`xml:"Issuer"\``, `Audience string \`xml:"Audience"\``. A `ref` attribute leaves both empty.
- `verify_jwt.go:127`: `if v.Issuer != "" {…}`, and `:136`: `if v.Audience != "" {…}`. With empty values, neither check runs.
- No field exists for `Subject` or `AdditionalClaims`, so those constraints are lost.

## Reproduction
Modified `testdata/integration/verify_jwt` (copy in `scratchpad/review-AUTH/jwtb`) to use:

```xml
<Issuer ref="private.expected_iss"/>
<Subject>svc-orders</Subject>
<AdditionalClaims><Claim name="scope" type="string">orders.write</Claim></AdditionalClaims>
<Audience ref="private.expected_aud"/>
```

`caddygee-cli transpile --fragment` exited 0 with no warning and emitted only `algorithm`, `public_key` and `policy_name`. No issuer, audience, subject or claim checks were emitted.

## Impact
A proxy that relies on audience, issuer, subject or claim checks accepts any token signed by the configured key. This matters most with shared identity providers, where one JWKS signs tokens for many APIs: a token for API X is replayable against API Y.

## Recommendation
- Fail the transpile, or at least emit a loud error, for any VerifyJWT element or attribute the gateway can't enforce: `ref` on Issuer or Audience, Subject, AdditionalClaims, `JWKS uriRef`, `Value ref`, and Source.
- Implement Subject and AdditionalClaims, and resolve `ref` values from flow variables at request time.
- Regression test: transpiling a bundle with `<Audience ref=…>` either fails or produces a `verify_jwt` that rejects a token with the wrong `aud`.
