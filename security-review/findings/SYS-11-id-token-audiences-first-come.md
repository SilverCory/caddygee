# SYS-11: ID token audiences are first come, first served and compared as URL strings, so a tenant can have the gateway mint its identity for another tenant's backend or for the gateway itself

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Likely (policy behaviour reproduced; Cloud Run's acceptance of both run.app URLs not tested here) |
| Component | Fragment policy `checkAudiences`, `planFragments` audience ownership, `google_auth`, `service_callout` |
| Location | `cmd/caddygee-server/fragment_policy.go:192-248`, `cmd/caddygee-server/ownership.go:112-114,217-228`, `modules/apigeecompat/tenant.go:45-51` |
| Affects | release |
| Attacker | Tenant with deploy rights |
| CWE | CWE-441 Unintended Proxy or Intermediary (Confused Deputy); CWE-863 Incorrect Authorization |
| Status | Open |

## Summary
POL-02's fix lets each ID token audience belong to one project, taken by the first served fragment that uses it unless `CADDYGEE_PATH_OWNERS` assigns it. Ownership compares `AudienceOrigin` strings. A tenant can therefore: claim a backend's audience before its owner deploys (Cloud Run's deterministic URL `https://<service>-<project-number>.<region>.run.app` is predictable); use a second spelling of an owned audience, such as the other run.app URL of the same Cloud Run service or an explicit `:443`; and claim the gateway's own audience (`CADDYGEE_AUDIENCE`). In each case the gateway mints its own service account's ID token for that service on the attacker's route.

## Details
- `ownership.go:112`: `conflictsAudience` is `o.audience == audience`. `AudienceOrigin` keeps an explicit port, so `https://svc.example.com:443` doesn't conflict with `https://svc.example.com`.
- Unassigned audiences have no owner until a served fragment uses them, and nothing reserves `s.audience`.
- `checkAudiences` binds the token to the audience's host, so the request goes to the victim's backend, carrying the gateway's identity and whatever path, method and body the attacker's client sends. The victim's own gateway policies (API keys, JWT, quota) are not on that route.
- The gateway service account must be able to invoke the victim backend, which is the case for every backend reached through `google_auth` or `service_callout` on this gateway. `docs/service-mesh.md` describes routes that trust the gateway's identity with `verify_google_idtoken`; a token for the gateway's own audience reaches those.

## Reproduction
`TestSecurity_SYS11_AudienceMustBeAssignedToTheProject` (`cmd/caddygee-server/security_sys2_test.go`) assigns `https://orders-abc123-uc.a.run.app` and `https://svc.example.com` to `tenant-a`, then `tenant-evil` deploys `google_auth` routes for `https://orders-123456789.us-central1.run.app`, `https://svc.example.com:443`, the gateway's audience, and an unassigned run.app URL. All four return 200. The `google_auth for the gateway's own audience` row of `TestSecurity_SYS2_HostileTenantIsolation` shows the same end to end. Not tested: that Cloud Run accepts a token for either of a service's run.app URLs, which its documentation describes.

## Impact
A tenant calls another tenant's backend as the gateway, bypassing the policies the owner put in front of it, or locks the owner out of its own audience (409). Combined with SYS-09, an upgrade releases audiences too.

## Recommendation
Fail closed: only mint ID tokens for audiences `CADDYGEE_PATH_OWNERS` assigns to the deploying project, normalise the default port when comparing, and refuse `CADDYGEE_AUDIENCE`. Document that every audience of a Cloud Run service, including both run.app URLs, must be assigned. Per-tenant service accounts would remove the shared identity altogether. Keep the unit test.

## Related
[AUTH-13](AUTH-13-gateway-audience-tokens-still-reach-tenants.md) covers the gateway's own audience from the verifying side (`/deploy` and proxies accepting the same audience). This finding covers tenants claiming audiences for the gateway to mint tokens for. Fix them together.
