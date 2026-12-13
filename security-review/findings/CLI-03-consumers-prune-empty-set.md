# CLI-03: `consumers sync --prune` with a mistyped `--file` or empty `--dir` deletes every managed key and secret

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers sync |
| Location | `internal/apikeys/config.go:89-93`, `cmd/caddygee/consumers.go:79-98`, `internal/apikeys/sync.go:138-155` |
| Affects | #11 |
| Attacker | None needed (operator or pipeline mistake); anyone able to change the pipeline's `--file` / `--dir` value |
| CWE | CWE-1188 Initialization of a Resource with an Insecure Default |
| Status | Fixed on release (`Sync` refuses `--prune` when no consumers files were found) |

## Summary
`Load` silently skips any proxy folder without the named consumers file, so a typo such as `--file consumers-prod.yml` (for `.yaml`), a wrong `--dir`, or a checkout missing the files yields zero APIs and no error. `Sync` with `--prune` then removes every managed app, key, product and secret in the project. `deploy --prune` refuses exactly this case; `consumers sync` does not.

## Details
```go
b, err := os.ReadFile(path)            // config.go:90
if errors.Is(err, os.ErrNotExist) {
    continue
}
```
`consumersSyncCmd` passes the empty slice to `Sync` (`consumers.go:93`), whose prune loop deletes everything `ManagedApps`/`ManagedProducts` return (`sync.go:142-155`). Secret deletion is permanent. Contrast `deployclient.MakePlan`: `if opts.Prune && len(local) == 0 { return ... "--prune would remove every stored fragment" }` (`internal/deployclient/run.go:65`).

## Reproduction
`TestPoC_WrongFileNamePrunesEverything` (scratch worktree): sync `orders` from `consumers-prod.yaml`, then `Load(dir, "consumers-prod.yml")` returns `[]` with `nil` error, and `Sync(..., Prune: true)` prints:
```text
app orders_web-app: remove, with its key and secret apikey_orders_web-app
product orders: remove
```
Store and secrets are empty afterwards.

## Impact
Outage of every API-key-protected proxy in the environment (after the 5-minute cache) and loss of every key secret; re-running with the right file mints new keys that each consumer must fetch again.

## Recommendation
Refuse `--prune` when `Load` found no consumers files (as `deploy` does), and consider refusing when a prune would delete more than N items or every managed app without a `--force`. Optionally fail when `--dir` has proxy folders but none has the named file. Regression test: `Sync` with zero APIs and `Prune: true` returns an error and deletes nothing.
