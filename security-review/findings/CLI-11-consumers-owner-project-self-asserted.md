# CLI-11: `--owner-project` is self-asserted, so any sync caller mints keys that work on another project's routes

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) for the documents sync writes; Likely (read in code) for the gateway accepting the key |
| Component | caddygee-cli consumers sync, docs/api-keys.md |
| Location | `cmd/caddygee/consumers.go:85-87`, `cmd/caddygee/consumers.go:114`, `internal/apikeys/sync.go:197-231`, `internal/apikeys/sync.go:233-258`, `docs/api-keys.md:43-45` |
| Affects | release |
| Attacker | Tenant, or any pipeline, that can run `consumers sync` against the gateway's Firestore and Secret Manager project |
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key |
| Status | Open |

## Summary
The CLI-01 and CLI-02 fixes scope products, apps and secrets to an owner project, and the docs now say "caddygee only accepts a key on routes deployed by its owner". The owner is just the `--owner-project` flag. Nothing checks that the caller is allowed to act for that project, so a tenant passes the victim's project ID and gets a key, readable only by itself, that the gateway accepts on the victim's routes. The same flag lets it prune the victim's apps and secrets (CLI-01) or rewrite the victim's product (CLI-02).

## Details
- `consumersSyncCmd` takes `owner` from the flag, defaulting to `--project` (`consumers.go:85-87`). It isn't compared with the caller's identity, and the CLI has no way to do so: the credentials sync needs (`roles/datastore.user` and Secret Manager admin on `apikey_*`) are the same for every owner.
- `syncProduct` and `syncApp` only refuse a document whose `project` differs from `Options.Owner` (`sync.go:211`, `sync.go:242`). With `Owner` set to the victim, the victim's product is "ours", and a new app `<api>_<consumer>` is created with `project: proj-victim` (`sync.go:265-274`).
- The secret's `caddygee-owner` label is written by the same caller (`gcp.go:149`), so the label check (`sync.go:256`) adds nothing.
- The gateway accepts a key when `app.project` equals the route's project and a product of that project lists the route's base path (`modules/apigeecompat/verify_api_key.go:211-217`, `findProductFor`). Both hold.

The victim's next sync only prints `app payments_backdoor: not in any consumers file; --prune removes it`. Without `--prune` the key stays.

## Reproduction
`TestSecurity_CLI11_DocsDoNotClaimOwnerScopingIsABoundary` in `internal/apikeys/security_cli2_test.go`:

1. The victim syncs `payments` (base path `/payments`), consumer `web`, owner `proj-victim`.
2. The attacker syncs a folder also named `payments`, with the same base path, consumer `backdoor`, readers `[user:attacker@example.com]`, and `Owner: "proj-victim"`.

Result: `apps/payments_backdoor` has `project: proj-victim` and `product_ids: [payments]`; product `payments` is unchanged (same base paths, so no update is reported). The key is in `apikey_payments_backdoor`, readable only by the attacker. The test then fails because the docs don't warn about this. Run with `CADDYGEE_SECURITY_RUN_OPEN=1`.

## Impact
A tenant that runs sync with its own pipeline gets a working API key for any other tenant's `verify_api_key`-protected proxy, with no change to the victim's product, so nothing looks different. It can also delete the victim's keys with `--prune`. The precondition is the same as round 1's CLI-02: the tenant can run sync against the shared project. Those credentials also allow direct Firestore writes (CLI-08), so the code isn't the only gap. But the docs now present owner scoping as tenant isolation, and the CLI encourages each project's pipeline to run sync with its own `--owner-project`.

## Recommendation
Don't present `--owner-project` as a boundary while it's a flag:
- Short term: state in `docs/api-keys.md` and the command help that the owner isn't verified, and that sync must run from one trusted pipeline per environment, never from tenant pipelines. Keep CLI-08's narrower role.
- Proper fix: move consumer management behind the deploy server's authenticated admin API, which already derives the project from the caller's token (`caller.ownerProject`). The CLI then calls the API, and the server writes Firestore and Secret Manager.

The test above checks the docs warning. A server-side fix needs a test that a caller authorised for project A can't create an app or product owned by project B.
