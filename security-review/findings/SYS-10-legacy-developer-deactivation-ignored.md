# SYS-10: Deactivating a developer created before the release revokes nothing, because XC-01's check only counts developers with the app's project and migrate never sets one

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | `verify_api_key` developer check, `caddygee-server migrate`, admin API |
| Location | `modules/apigeecompat/verify_api_key.go:231`, `cmd/caddygee-server/migrate.go:118-170`, `cmd/caddygee-server/admin_auth.go` (`requireOwned`) |
| Affects | release |
| Attacker | Holder of a key whose developer an operator has deactivated |
| CWE | CWE-613 Insufficient Session Expiration; CWE-863 Incorrect Authorization |
| Status | Open |

## Summary
XC-01's fix rejects a key only when `dev != nil && dev.Project == app.Project && dev.Status != "active"`. Every developer document written before this release has no `project`. `migrate` sets a project on products and apps and copies KVM maps, but never touches `developers`, and doesn't list them as needing a project. After the upgrade, apps get a project and their pre-release developers don't, so deactivating any of those developers has no effect. Tenants can't even try: `DELETE /developers/<id>` returns 404 because `requireOwned` hides records without their project. An operator's `DELETE` returns 204 and changes nothing. This is an incomplete fix of XC-01.

## Details
- `verify_api_key.go:231`: a developer of another project, or of no project, is skipped.
- `migrate.go`: `run` walks `api_products`, `apps` and `kvm` only.
- Developer IDs are global slugs of the email (`slugID`), so an app may also name a developer document owned by another project, which is skipped the same way (the squatting side is SRV-18).

## Reproduction
`TestSecurity_SYS10_LegacyDeveloperDeactivationRevokesKeys` (`integration/security_sys2_test.go`, Firestore emulator) seeds an app and product of `tenant-a` whose developer `legacy-dev` has `status: inactive` and no `project`. A first request with the app's key gets `200`, not `401`.

## Impact
Offboarding through developer deactivation, which XC-01 was fixed to support, silently fails for every developer that existed before the upgrade. The operator believes access is revoked.

## Recommendation
Have `migrate` give each developer the project of its apps (refusing developers whose apps span projects, as for apps), and report developers without a project as pending. Until then, have `verify_api_key` treat a developer document with no project as the app's, so a deactivated legacy developer still revokes. Keep the integration test.
