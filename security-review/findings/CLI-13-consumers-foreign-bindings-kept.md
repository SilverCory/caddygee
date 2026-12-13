# CLI-13: Sync adds keys to secrets whose other IAM bindings still grant access, and never reports them

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced against a fake Secret Manager API) |
| Component | caddygee-cli consumers sync, Secret Manager readers |
| Location | `internal/apikeys/gcp.go:166-198`, `internal/apikeys/sync.go:245-259`, `internal/apikeys/sync.go:301-317`, `docs/api-keys.md:26` |
| Affects | release |
| Attacker | Anyone with `setIamPolicy` on `apikey_*` secrets: any other sync identity under the documented role, or a project admin |
| CWE | CWE-732 Incorrect Permission Assignment for Critical Resource |
| Status | Open |

## Summary
`Readers` returns only the unconditional `roles/secretmanager.secretAccessor` binding, and `SetReaders` replaces only that binding. Every other binding is kept and never shown, including `roles/secretmanager.admin`, `roles/owner` and custom roles with `secretmanager.versions.access`. When sync adopts an existing secret that is managed and labelled for the owner, it adds a fresh key while those principals can still read it.

## Details
- `Readers` (`gcp.go:166-177`) picks the first unconditional accessor binding. `setReaders` compares only those members (`sync.go:360`), so dry runs and normal output never mention any other principal.
- `SetReaders` keeps `b.Role != accessorRole || b.Condition != nil` (`gcp.go:188`).
- `syncApp` adopts a secret when `info.Managed` and the owner label matches, even with no app document (`sync.go:251-259`). It then calls `AddVersion` (`sync.go:315`). Anyone who can create or relabel `apikey_*` secrets can set both labels, so the labels don't show that sync created the secret (see CLI-11).
- CLI-09 covers conditional bindings and policy version 1. This finding covers unconditional bindings of other roles, which CLI-09's fix would still keep.

## Reproduction
`TestSecurity_CLI13_AdoptedSecretKeepsNoOtherReader` (`internal/apikeys/security_cli2_test.go`) runs `Sync` with the real `SecretManager` against an `httptest` Secret Manager API. `apikey_orders_web` exists with labels `managed-by: caddygee-cli`, `caddygee-owner: proj-orders` and a binding `roles/secretmanager.admin: [user:attacker@example.com]`. Sync for owner `proj-orders` reports:
```text
app orders_web: create, mint key into secret apikey_orders_web
secret apikey_orders_web: readers [serviceAccount:web@orders.iam.gserviceaccount.com]
```
It adds the key version, and the admin binding for the attacker remains.

## Impact
A principal that planted a binding on a secret, or kept one from earlier, reads every key sync later puts there. Nothing in sync's output shows it. The docs say the readers list "replaces the secret's accessors".

## Recommendation
- Read the policy at version 3 (CLI-09).
- Treat any binding other than the managed accessor binding as foreign. Report its role and members on every run.
- Refuse to add a key version to a secret with foreign bindings that grant `versions.access`, at least when adopting a secret with no app document.
- Fix the docs to say which bindings sync leaves alone.

The test above accepts either refusing or removing the binding.
