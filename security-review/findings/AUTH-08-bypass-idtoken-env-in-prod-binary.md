# AUTH-08: `CADDYGEE_BYPASS_IDTOKEN=1` switches off Google ID token verification in the production binary

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | `verify_google_idtoken`, `service_callout` |
| Location | `modules/apigeecompat/verify_google_idtoken.go:48-51`; `modules/apigeecompat/service_callout.go:84-89` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Anyone, if the variable is ever set in a deployed environment |
| CWE | CWE-489 Active Debug Code |
| Status | Open |

## Summary
The released binary checks the test-only environment variable on every request. When it's set to `1`, any non-empty bearer token is accepted, and the raw token becomes the `email` claim. A client can then send `Authorization: Bearer allowed@example.com` to pass any allowlist. No Dockerfile, entrypoint or Cloud Build file sets it today, but nothing stops it or warns about it.

## Details
```go
if os.Getenv("CADDYGEE_BYPASS_IDTOKEN") == "1" {
    return token, token, "", nil
}
```
There is no startup log line, unlike `CADDYGEE_BYPASS_AUTH` in the server. The same variable makes `service_callout` send a static outbound token.

## Reproduction
Not run. Reading the code is enough: with the variable set, the validator returns before calling `idtoken.Validate`.

## Impact
A single misplaced variable (copied from integration test configuration into a Cloud Run service) disables authentication on every `VerifyGoogleIDToken` route, with no visible signal.

## Recommendation
- Put the bypass behind a build tag (`//go:build integration`), or inject the validator in tests through `googleIDTokenValidate` only.
- At minimum, log at error level during `Provision` when the variable is set.
- Regression test: build without the tag, set the variable, and confirm a junk token gets 401.
