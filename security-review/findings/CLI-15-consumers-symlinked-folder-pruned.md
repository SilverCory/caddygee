# CLI-15: `consumers` skips a symlinked proxy folder silently, so `--prune` deletes its keys

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers validate/sync |
| Location | `internal/apikeys/config.go:86-94` |
| Affects | release |
| Attacker | None needed (repository layout); anyone who can turn a proxy folder into a symlink in the repository |
| CWE | CWE-1188 Initialization of a Resource with an Insecure Default |
| Status | Open |

## Summary
`Load` skips every directory entry for which `DirEntry.IsDir()` is false, and that includes a symlink to a directory. A proxy folder that is a symlink (common for proxies shared between repositories or environments) disappears from the load without an error. `sync --prune` then deletes its apps, keys and secrets, permanently for the secrets. This is a variant of CLI-03, whose fix only covers the case where no file at all is found.

## Details
```go
for _, e := range entries {
    if !e.IsDir() {      // config.go:87, false for a symlink
        continue
    }
```
`validate` doesn't list the folder either, so a check that passes in CI doesn't show the gap. `deployclient.ReadDir` does follow symlinks (CLI-06), so the two commands treat the same layout differently.

## Reproduction
`TestSecurity_CLI15_SymlinkedProxyFolderNotSilentlySkipped` (`internal/apikeys/security_cli2_test.go`): `proxies/orders` is a real folder, and `proxies/payments` is a symlink to a folder with a consumers file. `Load` returns only `orders`. A prune sync then prints:
```text
app payments_web: remove, with its key and secret apikey_payments_web
product payments: remove
```

## Impact
Outage of every key for the skipped proxies, and permanent loss of their secrets, from a layout change with no visible error.

## Recommendation
Don't skip symlinks silently. Either fail `Load` on a symlinked entry ("proxy folder payments is a symlink"), which keeps CLI-06's no-symlink rule, or resolve it and require the target to stay under `--dir`. Regression test: the test above, which accepts either.
