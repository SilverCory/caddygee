# CLI-14: Sync lets any owner claim a product with no project, and migrate then gives it that product's legacy apps

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) for sync; Likely (read in code) for migrate |
| Component | caddygee-cli consumers sync, caddygee-server migrate |
| Location | `internal/apikeys/sync.go:211-219`, `cmd/caddygee-server/migrate.go` (`productProject`, apps loop) |
| Affects | release |
| Attacker | Tenant or pipeline that runs `consumers sync` with a folder named after a legacy product |
| CWE | CWE-284 Improper Access Control |
| Status | Open |

## Summary
`syncProduct` refuses a product only when `cur.Project != "" && cur.Project != owner`. A product with no project is claimed by whichever owner names it first, managed or not, and its `base_paths` are rewritten. Products from before the owner fields have no project. For those, `migrate` then assigns every legacy app of the product to the claimant's project, and reports nothing for the operator to review.

## Details
- `sync.go:211`: `if cur != nil && cur.Project != "" && cur.Project != s.opts.Owner`. An empty project passes, then `SetProduct` writes `project: <caller's owner>` and the caller's base paths.
- `migrate` gives an app the project of its products when they agree (`productProject`, then the apps loop), and prints `SET app <id> project=<claimant>`, not `NEEDS PROJECT`.
- The legitimate owner can no longer sync the product (`product payments belongs to project proj-attacker`).

## Reproduction
`TestSecurity_CLI14_ProjectlessProductNotClaimedBySync` (`internal/apikeys/security_cli2_test.go`): a managed `payments` product with no project and an approved legacy app `payments_web`. A sync for `proj-attacker` prints `product payments: update, base paths [/a-payments]`, and the product now has `project: proj-attacker`.

## Impact
On a gateway upgraded from before the owner fields, a tenant can take another tenant's legacy product, and after `migrate` that product's legacy keys. The keys then work only on the claimant's routes and stop working on the victim's. This is denial of service and confusion, not key disclosure, because the claimant can't read the legacy keys.

## Recommendation
In `syncProduct`, refuse a product whose project is empty or differs from the owner, and point at `caddygee-server migrate` (with a mapping line) as the way to assign one. `TestSyncTakesOverUnmanagedProduct` should then use a product that already has `Project: testOwner`. Regression test: the test above.
