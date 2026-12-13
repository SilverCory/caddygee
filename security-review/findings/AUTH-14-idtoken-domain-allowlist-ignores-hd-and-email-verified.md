# AUTH-14: `*@domain` allowlist entries ignore `hd`, and `email_verified` is never checked (AUTH-05 incomplete)

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Likely (module behaviour reproduced; Google account behaviour not run) |
| Component | `verify_google_idtoken` |
| Location | `modules/apigeecompat/verify_google_idtoken.go:56-68`, `:122-129`, `:147` |
| Affects | release |
| Attacker | Internet client with a Google account whose email address is at an allowlisted domain but isn't managed by it |
| CWE | CWE-287 Improper Authentication |
| Status | Open |

## Summary
The AUTH-05 fix made the allowlist mandatory and anchored, but skipped two of its recommendations. `email_verified` is not read, and a `*@example.com` entry matches on the email string alone. Google documents that domain restrictions must check the `hd` claim: a consumer Google account can carry any address, such as a former employee's work address, without belonging to that organisation.

## Details
- `googleIDTokenValidate` (`:56-68`) returns `email`, `sub` and `hd`. `email_verified` is dropped.
- `emailAllowed` (`:122-129`) compares the lowercased email with exact entries, or its domain with `*@` entries. `hd` is only stored as a flow variable (`:157`).
- `idtoken.Validate` checks signature, `aud` and `exp` only (see SRV-07).

## Reproduction
`modules/apigeecompat/security_auth2_test.go`, using the real `idtoken.Validate` with a test signing key:
- `TestSecurity_AUTH14_DomainAllowlistRequiresHostedDomain`: with `*@example.com`, a token for `mallory@example.com` with no `hd`, or with `hd` set to another organisation, gets 200.
- `TestSecurity_AUTH14_UnverifiedEmailIsRejected`: `email_verified` `false`, `"false"` or absent gets 200 for an exact entry.

Whether Google issues a token with `email_verified=false` today wasn't tested. A consumer account registered with a work address, which outlives the person's Workspace account, has a verified email and no `hd`.

## Impact
A route allowlisting `*@<company domain>` admits people outside the organisation who hold a Google account under a company address, including former staff. Service account domains (`*.iam.gserviceaccount.com`) aren't affected.

## Recommendation
- Require `email_verified == true` (boolean) for every match.
- For `*@<domain>` entries other than `*.iam.gserviceaccount.com`, also require `hd == <domain>`.
- Keep both tests above as regressions.
