# SRV-07: ID token checks are weaker than documented, and the auth bypass toggle has no production guard

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | caddygee-server auth |
| Location | `cmd/caddygee-server/main.go:91-96`, `cmd/caddygee-server/main.go:163-168`, `cmd/caddygee-server/main.go:460-496` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | caller with a Google-signed token; operator misconfiguration |
| CWE | CWE-287 Improper Authentication |
| Status | Open |

## Summary
The comment on `verifyIDToken` says `idtoken.Validate` verifies the issuer, but the library (google.golang.org/api v0.302.0) checks only signature, `aud` and `exp`; it also accepts ES256 tokens signed by IAP's keys. `email_verified` is not checked. Separately, `CADDYGEE_BYPASS_AUTH=1` turns off all authentication on `/deploy`, `/debug-token` and the API key admin API with only a log line, and in that mode the bearer value becomes the project namespace unvalidated.

## Details
- `main.go:460-462`: "verifies signature, expiry, issuer (accounts.google.com), AND audience". `idtoken/validate.go` `validate()` has no `iss` comparison. RS256 keys come from Google's OAuth2 certs; ES256 keys come from the IAP certs. With the audience set to the Cloud Run URL, an IAP-issued token is unlikely to match `aud`, so this is not exploitable today, but nothing in caddygee enforces the issuer it relies on.
- `email_verified` is not read. Service-account tokens always carry it as true, so the practical effect is limited to the debug and admin endpoints (SRV-05), which accept any Google identity.
- `extractProjectFromEmail` (`main.go:485-496`) maps `name@<x>.iam.gserviceaccount.com` to project `<x>`. Google-managed service agents (`service-<number>@gcp-sa-<service>.iam.gserviceaccount.com`) would all map to the shared namespace `gcp-sa-<service>`. Whether any service agent can mint an ID token for an arbitrary audience was not verified.
- `main.go:93-96`: the bypass is read from the environment on every start, with no check that the process is not on Cloud Run (`K_SERVICE` is set there). `bypassAuth` (`main.go:163-168`) returns the raw token as the project ID, so `Bearer ../x` or `Bearer a/b` writes outside the normal `<project>/` layout.

## Reproduction
Not run. Read in `cmd/caddygee-server/main.go` and in the module cache copy of `google.golang.org/api/idtoken/validate.go` (`validate`, lines 142-182).

## Impact
Defence-in-depth gaps. A single mistaken environment variable on the Cloud Run service turns the gateway into an open deploy target.

## Recommendation
- After `idtoken.Validate`, require `iss` in {`accounts.google.com`, `https://accounts.google.com`}, `email_verified == true`, and an `email` ending in `.iam.gserviceaccount.com` that is not a `gcp-sa-*` service agent. Fix the comment.
- Refuse to start with `CADDYGEE_BYPASS_AUTH=1` when `K_SERVICE` is set, or move the bypass behind a build tag used only by the integration test binary. In bypass mode, validate the project value against the GCP project ID pattern.

Regression test: unit tests for `verifyIDToken` with a stub validator returning a payload with a wrong issuer, `email_verified=false`, and a `gcp-sa-` email, each expecting rejection.
