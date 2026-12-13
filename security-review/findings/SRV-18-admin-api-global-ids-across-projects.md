# SRV-18: Admin API developer and product IDs are global, so tenants can squat and probe each other's, and apps can use another project's developer

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced against the Firestore emulator) |
| Component | caddygee-server API key admin API |
| Location | `cmd/caddygee-server/apikeys.go:84-88`, `apikeys.go:200-244`, `apikeys.go:449-454` |
| Affects | release |
| Attacker | tenant with admin API access (any service account in CADDYGEE_ALLOWED_CALLERS) |
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key |
| Status | Open |

## Summary
Developers are keyed by `slugID(email)` and products by `slugID(name)` across every project. The first project to use an email or name owns it, so another tenant can block a project from registering its own developers or products, and the 409 message tells it the ID belongs to another project. `POST /apps` doesn't check that `developer_id` exists or belongs to the caller's project.

## Details
- `handleDevelopers` and `handleProducts` refuse with 409 "belongs to another project" when `existingOwnedByOther` is true. Developer emails are the developers' real addresses, so a tenant can probe which emails another project has registered, and block it from registering them.
- `handleApps` checks each product with `requireProductOf`, but uses `req.DeveloperID` unchecked. An app can sit under another project's developer, so the gateway sets that developer's details on the app's requests and ties the app's status to theirs.

## Reproduction
With the emulator and `CADDYGEE_SECURITY_RUN_OPEN=1`:
```
TestSecurity_SRV18_DeveloperEmailCannotBeSquattedByAnotherProject: project-a can't register its developer ... : 409 a developer with that email belongs to another project
TestSecurity_SRV18_AppCannotUseAnotherProjectsDeveloper: project-b created an app under project-a's developer adev-...-example-com
```

## Impact
Denial of onboarding for another tenant's developers and product names, a probe for which developer emails other projects have, and apps tied to another project's developer.

## Recommendation
Key developers and products by project as well (`<project>--<slug>`), or store them under a per-project parent document. Check in `handleApps` that the developer exists and belongs to the app's project.

## Related
[AUTH-17](AUTH-17-developer-ids-global-across-projects.md) covers the effect on the XC-01 developer check, and a re-POST that reactivates a deactivated developer. Fix them together.
