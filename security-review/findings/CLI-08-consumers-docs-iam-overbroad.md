# CLI-08: Recommended IAM for `consumers sync` is broader than needed and the condition may not cover create

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in docs and code, not run against GCP) |
| Component | docs/api-keys.md Permissions |
| Location | `docs/api-keys.md:64-71`, `cmd/caddygee/consumers.go:72-73` |
| Affects | #11 |
| Attacker | Anyone who compromises or can change the pipeline running `consumers sync` |
| CWE | CWE-250 Execution with Unnecessary Privileges |
| Status | Open |

## Summary
The docs grant the sync identity `roles/secretmanager.admin` (conditioned on `apikey_` secrets) and project-wide `roles/datastore.user`. Sync never reads a secret version, yet admin includes `secretmanager.versions.access`, so the pipeline identity can read every consumer key directly. `datastore.user` gives it read/write over the whole gateway database: every tenant's keys, apps, products, KVM entries and quota counters.

## Details
Operations sync performs (`internal/apikeys/gcp.go`): `secrets.get`, `secrets.create`, `secrets.getIamPolicy`, `secrets.setIamPolicy`, `secrets.delete`, `versions.add`. A custom role with exactly those avoids `versions.access`, `versions.destroy/disable` and `secrets.update`. `setIamPolicy` still lets the identity grant itself access, so the gain is mainly audit visibility (an IAM change is logged and visible) rather than a hard boundary.

The condition `resource.name.startsWith("projects/<number>/secrets/apikey_")` covers secrets and their versions. Whether `secretmanager.secrets.create` is evaluated against the new secret's name or the parent project was not verifiable offline; if it is the project, create is denied and operators may drop the condition to make it work.

## Reproduction
Not run against GCP.

## Impact
A compromised sync pipeline reads every API key in the environment and can edit any tenant's Firestore data; combined with CLI-01/CLI-02 there is no per-tenant boundary at the data layer.

## Recommendation
Document a custom role with the six permissions above, keep the name-prefix condition, and verify (and state) how `secrets.create` evaluates it. State plainly that `datastore.user` grants access to all tenants' data, so sync should run from one central, trusted pipeline per environment rather than from each tenant.
