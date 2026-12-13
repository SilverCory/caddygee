# CLI-02: Consumers file with a colliding folder name takes over another owner's key secret readers and product

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers sync |
| Location | `internal/apikeys/sync.go:171-201`, `internal/apikeys/sync.go:203-246`, `internal/apikeys/sync.go:289-308`, `internal/apikeys/gcp.go:127-134` |
| Affects | #11 |
| Attacker | Tenant (or second repo) able to run `consumers sync` against the shared Firestore project |
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key |
| Status | Fixed on release (sync refuses a key secret without its `managed-by` label or with another owner's `caddygee-owner` label) |

## Summary
Product and app IDs come only from the proxy folder name and consumer name. A second consumers file using the same folder name (`payments`) and consumer name (`web`) is treated as the owner of the existing managed app: sync replaces the secret's `secretAccessor` binding with its own readers, so it can read the other owner's live API key, and rewrites the product's `base_paths` and quota from its own bundle.

## Details
- `syncApp` only refuses an app whose `managed_by` differs (`sync.go:209`). An app another pipeline created carries the same marker, so it passes. With rotation unchanged, `updateApp` runs `setReaders(want.Secret, readers)` (`sync.go:307`), and `SetReaders` drops the existing unconditional accessor binding and installs the new list (`gcp.go:175-183`). The key value in the secret is untouched.
- `syncProduct` overwrites any product of that name: unmanaged ones are explicitly taken over (`sync.go:187`), managed ones updated (`sync.go:189`). `base_paths` come from whatever `apiproxy` sits in the caller's `--dir` (`config.go:100`), which need not be the deployed bundle. `Set` replaces the whole document, so a hand-made product's narrower `base_paths`, quota and audit fields (`created_by`) are lost.
- `Exists` (`gcp.go:127`) ignores the `managed-by` label `Create` sets, so a pre-existing, hand-made secret named `apikey_<api>_<consumer>` is adopted: its readers are replaced and a key version is added to it.

## Reproduction
`TestPoC_NameCollisionTakesOverSecretReaders` (scratch worktree):

1. Owner B syncs `payments` / consumer `web`, readers `[serviceAccount:b@...]`, base path `/payments`.
2. Owner A syncs its own folder also named `payments` / consumer `web`, readers `[user:attacker@example.com]`, bundle base path `/a-payments`.

Output of step 2:
```text
product payments: update, base paths [/a-payments]
secret apikey_payments_web: readers [user:attacker@example.com]
```
B's key is unchanged and now readable only by A; B's product now covers `/a-payments` instead of `/payments`, so B's keys stop working on B's proxy, and any `base_paths` A picks (including another proxy's) are granted to B's apps.

## Impact
Cross-tenant read of a live API key, and arbitrary widening or narrowing of which proxies another tenant's keys are accepted on. Precondition: the attacker runs sync against the same project (they need `roles/datastore.user`, which also allows direct document writes, so this is chiefly a tooling-isolation gap that makes cross-tenant takeover silent and one-line). With hand-made products the takeover is documented, but the widening/narrowing of existing apps' access is not.

## Recommendation
Same owner scoping as CLI-01: record an owner on products, apps and secrets (label) and refuse to touch documents or secrets with a different owner, or namespace IDs by owner. Require the `managed-by` label (and owner) on an existing secret before adopting it. For unmanaged products, refuse takeover unless a flag is passed, and report the old and new `base_paths`. Regression tests: a second owner syncing the same `<api>/<consumer>` must fail without changing readers; adopting an unlabelled secret must fail.

## Progress
Fixed in two steps. On feat/consumers-sync: products and apps record an owner project, and sync refuses to change one owned by another project, so a colliding consumers file from another project no longer replaces the secret's readers. On release: secrets `sync` creates carry `managed-by` and `caddygee-owner` labels, and `sync` refuses an existing secret without them or with another owner.
