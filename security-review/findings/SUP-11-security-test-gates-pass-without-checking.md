# SUP-11: Security-test CI gates pass without checking: a fixed Critical's regression test still skips, the fuzz matrix drifts, and the findings job ignores its own failure

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | CI security-test framework (`TestOpenFindingsMatchReview`, `ci.yml` `security` and `fuzz` jobs) |
| Location | `internal/securitytest/open_findings_test.go:13`, `internal/securitytest/open_findings_test.go:21-23`, `internal/securitytest/open_findings_test.go:71`, `integration/security_sys_test.go:447`, `integration/security_sys_test.go:470-472`, `.github/workflows/ci.yml:61-68`, `.github/workflows/ci.yml:93-125` |
| Affects | release |
| Attacker | n/a (regression-detection gap) |
| CWE | CWE-1164 Irrelevant Code (security checks that don't execute) |
| Status | Open |

## Summary
`TestOpenFindingsMatchReview` is meant to stop a fixed finding's test from skipping. It finds `securitytest.Open` calls with a regex, so a call whose ID isn't a string literal is invisible to it. Because of that, the SRV-01 regression case in `TestSecurity_SYS04_HostileTenantIsolation` (site block breakout) still skips in CI, though SRV-01, a Critical, is fixed. It passes when run.

The rest of the framework has similar gaps:
- The check also accepts any `Duplicate…` status as open, and skips when the findings directory is missing.
- The "Security findings" job pipes `go test` into `tee` without `pipefail`, so it passes when the check fails.
- The fuzz matrix is a hand-kept list. A renamed target passes as a no-op, and three round-2 targets are already missing from it.

## Details
- **Non-literal IDs are invisible.** `open_findings_test.go:13`'s regex is `securitytest\.Open\(\s*\w+\s*,\s*"([A-Z]+-\d+)"\s*\)`. `TestSecurity_SYS04_HostileTenantIsolation` (`security_sys_test.go:470-472`) calls `securitytest.Open(t, a.open)`, and its table row `{name: "site block breakout", open: "SRV-01", …}` (line 447) keeps that case skipped. `TestSecurity_SYS04_MultiTenantClientAttacks` does the same at line 363 for SYS-05 and SYS-07, which are both still open today. The regex also misses a gofmt-formatted multi-line call, which ends in a trailing comma (`"SRV-01",\n)`), and calls made through an aliased import.
- **`Duplicate` counts as open.** `open_findings_test.go:71` accepts any status starting with `Duplicate`. SUP-01's status is "Duplicate of SRV-01; fixed with it on security/fixes", so `securitytest.Open(t, "SUP-01")` would skip forever while the check passes.
- **Missing directory skips.** `open_findings_test.go:21-23` calls `t.Skipf` when `security-review/findings` doesn't exist, so moving or pruning it turns the check off.
- **Findings job ignores failure.** `ci.yml:63` runs `go test … | tee open.log` in a `run:` step with no `shell:`. GitHub runs that as `bash -e {0}`, without `-o pipefail`, so the step takes `tee`'s exit status, and the job summary lists the stale ID as "open". Only the `test` job, which also runs this test inside `./...`, blocks the merge.
- **Fuzz matrix drift.** `ci.yml:96-113` hard-codes 17 targets, and `ci.yml:125` runs `go test <pkg> -run '^$' -fuzz '^<target>$'`. When nothing matches, Go prints `testing: warning: no fuzz tests to fuzz` and exits 0, so a renamed target becomes a passing no-op. Nothing compares the matrix with the tree. `FuzzSyncOwnerIsolation`, `FuzzConsumersFileReaders` (`internal/apikeys/security_cli2_test.go`) and `FuzzClientNeverFollowsRedirect` (`internal/deployclient/security_cli2_test.go`) are already missing from it.

## Reproduction
```bash
go test -tags integration ./integration/ -run 'TestSecurity_SYS04_HostileTenantIsolation/site_block_breakout' -v
#   security_sys_test.go:471: open security finding SRV-01 ... --- SKIP
CADDYGEE_SECURITY_RUN_OPEN=1 go test -tags integration ./integration/ -run 'TestSecurity_SYS04_HostileTenantIsolation/site_block_breakout' -v
#   gate0 policy rejected aaa-evil/x.caddyfile: fragment not allowed: line 4: unbalanced closing brace ... --- PASS
go test ./internal/apikeys -run '^$' -fuzz '^FuzzDoesNotExist$' -fuzztime 5s; echo $?   # PASS, 0
bash -e -c 'false | tee /dev/null'; echo $?                                             # 0
```

In a scratch copy, I added `securitytest.Open(t, "SUP-02")` (SUP-02 is fixed) and ran the `open findings` step body under `bash -e`. Output: `--- FAIL: TestOpenFindingsMatchReview` … `step exit=0`. With `"SUP-01"` instead, the check passes. With the findings directory removed, it skips.

These fail today: `TestSecurity_SUP11_OpenCallsNameFindingsLiterally`, `TestSecurity_SUP11_FuzzMatrixMatchesTargets`, `TestSecurity_SUP11_FindingsJobFailsOnTestFailure`, and the fuzz target `FuzzSUPOpenCallAlwaysDetected` with a multi-line seed (`internal/securitytest/security_sup2_test.go`).

## Impact
A fixed finding's test can keep skipping, or skip again, and a fuzz target can be dropped, while CI reports success. A regression would then ship in the next release. Today the SRV-01 site-block breakout is guarded only by `TestSecurity_SRV01_*` unit tests, not by its end-to-end case. No current finding is reopened.

## Recommendation
- Make `securitytest.Open` enforce this at run time. It should read `security-review/findings/<id>-*.md` and call `t.Fatalf` unless the status is `Open`, or `Duplicate of X` where X is open. That covers variables, aliases and formatting without a regex. Fail, rather than skip, when the directory is missing. Remove `open: "SRV-01"` from `sysTenantAttacks`.
- Add `shell: bash` to the `open findings` step (GitHub then adds `-o pipefail`).
- Generate the fuzz matrix from `go test -list '^Fuzz' ./...`, or keep `TestSecurity_SUP11_FuzzMatrixMatchesTargets`. In the fuzz step, fail when the output contains `no fuzz tests to fuzz`.

## Progress
Partly fixed on `security/review-2`. The `security` job's step uses `shell: bash`, so a failing test fails it. The fuzz matrix lists every fuzz target, and each fuzz step checks its target exists with `go test -list` first. `TestSecurity_SUP11_FuzzMatrixMatchesTargets` and `TestSecurity_SUP11_FindingsJobFailsOnTestFailure` now always run, so a target added without a matrix entry fails CI. The stale `open: "SRV-01"` row in the SYS-04 matrix is removed on `release`. Still open: the open-call regex, `Duplicate…` statuses counted as open, and the check skipping when `findings/` is missing.
