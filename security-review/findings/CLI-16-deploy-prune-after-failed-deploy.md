# CLI-16: `deploy --prune` removes stored fragments even when a deploy in the same run failed

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli deploy (`internal/deployclient`) |
| Location | `internal/deployclient/run.go:103-149` |
| Affects | release |
| Attacker | None needed; anyone whose fragment the server rejects, e.g. under a newly stricter fragment policy |
| CWE | CWE-754 Improper Check for Unusual or Exceptional Conditions |
| Status | Open |

## Summary
`Run` deploys every fragment, then removes every stored fragment not in `--dir`, whether or not any deploy failed. The comment says "Deploying before removing keeps a route served if its replacement fails". That only holds when the replacement has the same name. After a rename or split (`orders` becomes `orders-v2`), a rejected `orders-v2` plus `--prune` deletes `orders`, and the proxy stops being served.

## Details
The remove loop (`run.go:131-141`) doesn't check `failed`. The server now rejects more fragments than before (fragment policy, ownership, `mergeLoadable`), so partial failures are more likely.

## Reproduction
`TestSecurity_CLI16_PruneSkippedWhenADeployFailed` (`internal/deployclient/security_cli2_test.go`): the server stores `orders`, and `POST orders-v2` returns 400. `Run(..., Prune: true)` reports `FAILED deploy orders-v2` and then `removed orders`.

## Impact
An outage of a proxy (requests get 404) from a routine rename, triggered by any deploy rejection. This fails closed, so it isn't a security bypass.

## Recommendation
Skip removals when any deploy failed, report `skipping N removal(s) because M deploy(s) failed`, and still exit non-zero. Regression test: the test above.
