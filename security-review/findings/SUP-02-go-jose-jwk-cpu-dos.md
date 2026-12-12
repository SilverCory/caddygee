# SUP-02: go-jose v4.1.5 (GO-2026-6810) lets an unauthenticated JWT burn CPU in verify_jwt

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `verify_jwt` (go-jose dependency) |
| Location | `go.mod:11`, `modules/apigeecompat/verify_jwt.go:110`, `modules/apigeecompat/verify_jwt.go:227` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client |
| CWE | CWE-1395 Dependency on Vulnerable Third-Party Component |
| Status | Fixed on release (go-jose v4.1.9) |

## Summary
`github.com/go-jose/go-jose/v4` v4.1.5 is affected by GO-2026-6810 (GHSA-mgcc-cww5-fp2q), fixed in v4.1.6. `jwt.ParseSigned` parses an embedded `jwk` header, including private RSA parameters, and runs `rsa.PrivateKey.Validate` on unbounded sizes before any signature check. Any client can send a crafted bearer token to any `verify_jwt` route and make each request cost tens of milliseconds of CPU.

## Details
- `verify_jwt.go:110`: `jwt.ParseSigned(rawToken, ...)` runs on every request with a bearer token, before signature verification. `verify_jwt.go:227` parses the same token a second time on the JWKS path.
- In v4.1.5, `rawHeader.getJWK` → `JSONWebKey.UnmarshalJSON` accepts `d`/`p`/`q` and validates a private key of any modulus size. v4.1.6 rejects private parameters in headers and caps the modulus at 4096 bits.
- Caddy's default `MaxHeaderBytes` is 16 KiB (`caddyhttp/app.go:272` in v2.11.7), which caps the token at about 16 KB. That cap is why this is Low rather than higher. A library-level test with no header cap took 7.4 s for a 175 KB token.

## Reproduction
Generator: `scratchpad/review-SUP/jose/gen/main.go`. It builds a header `{"alg":"RS256","jwk":{"kty":"RSA","n":p*q,"e":"AQAB","d":random,"p":64-bit prime,"q":large odd}}` with payload `e30` and a junk signature. I ran a built `caddy` with:

```caddyfile
route /orders/* {
	verify_jwt {
		algorithm RS256
		policy_name CheckJWT
		public_key `<2048-bit PEM>`
	}
	respond "ok"
}
```

Observed, all returning 401:

| Token | Time |
|---|---|
| Normal invalid token | 1.3 ms |
| Crafted, 13.5 KB | 19–24 ms |
| Crafted, 14.8 KB | 45–54 ms |
| Crafted, 15.8 KB | 52–83 ms |

Calling `ParseSigned` directly with v4.1.6 returns `JWK contains private parameters` in under 3 ms for every size.

## Impact
About 50x CPU amplification per request on routes with `verify_jwt`. Cloud Run instances have 1 vCPU, so a few dozen requests per second per instance saturate the gateway for every tenant, until autoscaling hits `max-instances=10`. No credentials are needed.

## Recommendation
Bump to `github.com/go-jose/go-jose/v4 v4.1.6` or later (latest on the proxy is v4.1.9). Also reject tokens whose header carries `jwk`, `jku` or `x5c` before parsing, since `verify_jwt` never uses embedded keys. Add a unit test that sends a token with an embedded private JWK and expects a 401 within a small time budget. Run `govulncheck` in CI (see SUP-03).
