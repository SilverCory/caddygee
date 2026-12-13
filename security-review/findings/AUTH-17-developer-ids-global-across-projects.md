# AUTH-17: Developer IDs are global, so a project can't register or deactivate a developer another project registered first (XC-01 gap)

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `verify_api_key` developer check; admin API `/developers` |
| Location | `modules/apigeecompat/verify_api_key.go:223-238`; `cmd/caddygee-server/apikeys.go:88-92` |
| Affects | release |
| Attacker | Tenant with admin API access to its own project (or no attacker: two projects sharing a partner) |
| CWE | CWE-284 Improper Access Control |
| Status | Open |

## Summary
The XC-01 fix rejects keys whose developer document is not active, but only when the document's project equals the app's (`dev.Project == app.Project`). Developer document IDs are a slug of the email (or, from `consumers sync`, the consumer name) with no project in them. When project B registers a developer first, project A gets 409 for the same email, can never create or deactivate it, and its apps naming that developer skip the status check.

## Details
- `verify_api_key.go:231`: `if dev != nil && dev.Project == app.Project && dev.Status != "active"`. B's document is ignored for A's apps, which is right, but A has no document of its own.
- `apikeys.go:88-92`: `devID := slugID(req.Email)`, and `existingOwnedByOther` answers 409. The email isn't validated, so `email: "web"` gives ID `web`, the developer ID `consumers sync` gives a consumer named `web`.
- `slugID` also maps different emails to one ID (`a.b@x.com` and `a-b@x.com`). Within one project, re-registering a colliding email overwrites the document and sets it back to `active`.

## Reproduction
`TestSecurity_AUTH17_DeveloperIDNotTakenByAnotherProject` (`cmd/caddygee-server/security_auth2_test.go`, needs the Firestore emulator): after project-b registers `partner-…@example.com`, project-a's registration gets `409 a developer with that email belongs to another project`.

No cross-project revocation was found: B's documents never affect A's keys.

## Impact
A project loses developer-level revocation for any developer ID another project took first, by accident (a partner used by two tenants) or deliberately (registering predictable IDs). Its keys can still be revoked app by app.

## Recommendation
Scope developer documents by project (for example `developers/<project>__<id>`, or a `(project, developer_id)` lookup in `verify_api_key`), validate emails, and refuse to overwrite an existing developer on `POST` instead of resetting its status.

## Related
[SRV-18](SRV-18-admin-api-global-ids-across-projects.md) covers the same global developer IDs from the admin API side, plus global product IDs and apps naming another project's developer. Fix them together.
