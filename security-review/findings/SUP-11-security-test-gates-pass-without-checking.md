# SUP-11: Security-test CI gates pass without checking: a fixed Critical's regression test still skips, the fuzz matrix drifts, and the findings job ignores its own failure

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | CI security-test framework (the test-skip mechanism for unfixed findings, `ci.yml` `security` and `fuzz` jobs) |
| Location | `.github/workflows/ci.yml` (`security` job, `fuzz` matrix and step), `internal/securitytest/` |
| Affects | release |
| Attacker | n/a (regression-detection gap) |
| CWE | CWE-1164 Irrelevant Code (security checks that don't execute) |
| Status | Fixed on release (the skip mechanism is removed, the fuzz matrix is compared with the tree, the fuzz step checks each target exists, and workflow steps that pipe `go test` use `pipefail`) |

## Summary
Security tests for unfixed findings used to skip in CI. A check that a skip was removed when its finding was fixed found those skips with a regex, so a skip whose ID wasn't a string literal was invisible to it. The SRV-01 regression case in the hostile-tenant integration test (site block breakout) therefore kept skipping after SRV-01, a Critical, was fixed. It passed when run.

The rest of the framework had similar gaps:
- The check accepted any `Duplicate…` status as open, and skipped when the findings directory was missing.
- The "Security findings" job piped `go test` into `tee` without `pipefail`, so it passed when the check failed.
- The fuzz matrix was a hand-kept list. A renamed target passed as a no-op, and three targets were already missing from it.

## Details
- **Non-literal IDs were invisible.** The regex matched only a skip call with a literal ID. A table-driven call, a gofmt-formatted multi-line call or an aliased import was missed.
- **`Duplicate` counted as open.** Any status starting with `Duplicate` was accepted, so a skip for a finding fixed as a duplicate would last forever while the check passed.
- **Missing directory skipped.** The check called `t.Skipf` when `security-review/findings` didn't exist, so moving or pruning it turned the check off.
- **Findings job ignored failure.** The step ran `go test … | tee` in a `run:` step with no `shell:`. GitHub runs that as `bash -e {0}`, without `-o pipefail`, so the step took `tee`'s exit status. Only the `test` job, which also ran the check inside `./...`, blocked the merge.
- **Fuzz matrix drift.** The matrix hard-coded the targets, and the step ran `go test <pkg> -run '^$' -fuzz '^<target>$'`. When nothing matches, Go prints `testing: warning: no fuzz tests to fuzz` and exits 0, so a renamed target became a passing no-op. Nothing compared the matrix with the tree.

## Reproduction
```bash
go test ./internal/apikeys -run '^$' -fuzz '^FuzzDoesNotExist$' -fuzztime 5s; echo $?   # PASS, 0
bash -e -c 'false | tee /dev/null'; echo $?                                             # 0
```

The first command shows a missing fuzz target passing. The second shows `tee` hiding a failing command in a pipe. In a scratch copy, a skip naming a finding that was already fixed was not reported by the check, and a skip naming a duplicate-status finding passed it. With the findings directory removed, the check skipped.

## Impact
A fixed finding's test could keep skipping, or skip again, and a fuzz target could be dropped, while CI reported success. A regression would then ship in the next release. The SRV-01 site-block breakout was guarded only by unit tests, not by its end-to-end case. No finding was reopened.

## Recommendation
- Remove the skip mechanism. Keep tests for unfixed findings out of the tree until the fix lands.
- Add `shell: bash` to workflow steps that pipe `go test` (GitHub then adds `-o pipefail`).
- Keep `TestSecurity_SUP11_FuzzMatrixMatchesTargets`, and in the fuzz step check the target exists with `go test -list` before fuzzing it.

## Progress
Fixed on `release`. The skip mechanism and its check are removed. Unfixed findings are tracked as private security advisories, and the fix PR adds the finding's test and publishes its file in this directory. `TestFindingReferencesArePublished` (`internal/securitytest/findings_test.go`) fails when the repository names a finding that has no file here. `TestSecurity_SUP11_FuzzMatrixMatchesTargets` compares the fuzz matrix with the tree. Each fuzz step checks its target exists with `go test -list`. `TestSecurity_SUP11_FindingsJobFailsOnTestFailure` checks that workflow steps piping `go test` use `pipefail`. Both tests are in `internal/securitytest/workflows_test.go`.
