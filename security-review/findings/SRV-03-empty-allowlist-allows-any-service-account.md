# SRV-03: Unset CADDYGEE_ALLOWED_CALLERS lets any Google service account in any project deploy

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server /deploy auth |
| Location | `cmd/caddygee-server/main.go:82-85`, `cmd/caddygee-server/main.go:462-480`, `cmd/caddygee-server/main.go:705-707` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | any internet user with a GCP account |
| CWE | CWE-1188 Initialization of a Resource with an Insecure Default |
| Status | Fixed on release (an empty or unset CADDYGEE_ALLOWED_CALLERS denies every /deploy caller) |

## Summary
The caller allowlist is optional and fails open: when `CADDYGEE_ALLOWED_CALLERS` is unset or empty, any Google-signed ID token whose `aud` is the gateway URL is accepted, and the caller becomes a tenant named after its own project. Anyone can create a GCP project and service account and mint such a token, so the default configuration has no deploy authorization at all.

## Details
```go
func (s *deployServer) callerAllowed(email string) bool {
	return len(s.allowedCallers) == 0 || s.allowedCallers[strings.ToLower(email)]
}
```
(`main.go:705-707`). Startup only logs a warning (`main.go:83-85`). `idtoken.Validate` checks the signature, `aud` and `exp` only, and the audience is the public Cloud Run URL, so `gcloud auth print-identity-token --audiences=<gateway URL>` from any project's service account passes. The project ID is then taken from the caller's own email (`main.go:476`), so the attacker gets a fresh namespace and no existing check stops it.

`CADDYGEE_ALLOWED_CALLERS` is also a single global list. An allowed caller is a tenant for its own project only, which is correct, but there is no per-project mapping, so the list cannot express "this service account may deploy only service X".

## Reproduction
`TestCallerAllowed` in `cmd/caddygee-server/sync_test.go:41-45` asserts the fail-open behaviour (`empty allowlist should allow any caller`), and it passes (`go test ./cmd/caddygee-server/ -run TestCallerAllowed`). Minting a token from an unrelated project against a real deployment was not run (no outside network calls).

## Impact
Combined with SRV-01 and SRV-02, an unauthenticated outsider with a free GCP account can take over the gateway, read its secrets and hijack every tenant's traffic. Even after SRV-01 is fixed, an outsider can add routes to a shared production gateway and consume its resources.

## Recommendation
Fail closed: refuse to enable `/deploy` (503, as already done for a missing `CADDYGEE_AUDIENCE`) when the allowlist is empty, unless an explicit `CADDYGEE_ALLOW_ANY_CALLER=1` is set for local development. Better, replace the list with a mapping of caller email to the project namespace and service names it may write. Change `TestCallerAllowed` to assert that an empty list allows nobody.
