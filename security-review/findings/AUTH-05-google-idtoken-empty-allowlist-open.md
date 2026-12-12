# AUTH-05: `verify_google_idtoken` with no allowed_emails accepts any Google account on the internet

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Likely (read in code, not run) |
| Component | `verify_google_idtoken` |
| Location | `modules/apigeecompat/verify_google_idtoken.go:91-111`; `internal/transpiler/mapper.go:604-616` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Unauthenticated internet client with any Google account or service account |
| CWE | CWE-1188 Insecure Default Initialization of Resource |
| Status | Fixed on release (allowed_emails is required by the transpiler and at provision; exact or anchored *@domain matching, case-insensitive) |

## Summary
Without `<AllowedEmails>`, the module accepts any Google-signed ID token whose `aud` matches. Anyone can mint such a token for an arbitrary audience by creating a service account in their own project. So the policy authenticates nothing. The description, "verifies Cloud Run service-to-service callers", suggests Cloud Run IAM semantics, but no IAM check takes place.

## Details
- `idtoken.Validate` (google.golang.org/api v0.302.0) checks only the signature (RS256 against Google's OAuth2 certificates, or ES256 against IAP's keys), `exp` and that `aud` equals the configured audience. It doesn't check `iss` (see SRV-07) or who the caller is.
- `verify_google_idtoken.go:98`: the allowlist runs only when `len(v.AllowedEmails) > 0`.
- `email_verified` and `hd` are never checked. `hd` is only stored in a flow variable.
- The transpiler emits no `allowed_emails` when the XML has none, and the policy still deploys.

## Reproduction
Not run, because the review environment has no Google credentials. Expected steps:

```sh
gcloud iam service-accounts create probe --project attacker-project
gcloud auth print-identity-token --impersonate-service-account probe@attacker-project.iam.gserviceaccount.com \
  --audiences https://gateway.example.com
curl -H "Authorization: Bearer $TOKEN" https://gateway.example.com/<proxy>
```

The request passes `verify_google_idtoken` for a policy without `<AllowedEmails>`.

## Impact
Proxies that use `VerifyGoogleIDToken` as their only caller check are open to anyone with a Google account. The audience is usually the gateway's public URL, which is easy to find.

## Recommendation
- Make `allowed_emails` (or a domain or project suffix rule) required. Fail `Provision` and the transpile when it's empty, unless an explicit `allow_any_google_account` flag is set.
- Check that `iss` is `accounts.google.com` or `https://accounts.google.com` and that `alg` is RS256, because the library checks neither.
- When matching user accounts, require `email_verified == true`. Compare emails case-insensitively after lowercasing both sides.
- Regression test: `Provision` fails with no allowlist, and a validated token whose email isn't in the list gets 403.
