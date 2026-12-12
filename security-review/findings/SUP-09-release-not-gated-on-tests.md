# SUP-09: Release publishes images without waiting for CI tests, and overlapping releases can move `latest` backwards

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Likely (read in code, not run) |
| Component | GitHub Actions release |
| Location | `.github/workflows/release.yml:1-85`, `.github/workflows/ci.yml:3-7` |
| Affects | master (and every branch, which share the workflows) |
| Attacker | n/a (process gap); anyone whose change gets merged to master |
| CWE | CWE-1357 Reliance on Insufficiently Trustworthy Component |
| Status | Fixed on release (release runs the CI workflow first, and releases are serialised) |

## Summary
`release.yml` and `ci.yml` are independent workflows that both start on a push to master. The `docker` job only `needs: tag` and never waits for `go vet`, `go test`, the integration suite, or the security tests now being added. A commit that fails CI, including one that reintroduces a fixed security finding, is still tagged and pushed to GHCR as `latest`. With no `concurrency:` group either, two merges close together race, and the older build can finish last and overwrite `latest`.

## Details
- `release.yml:48-51`: `docker` has `needs: tag` only. `tag` (`:14-32`) runs `github-tag-action` with no test step. Nothing in `release.yml` runs `go test` or calls `ci.yml`, which has no `workflow_call` trigger.
- `ci.yml:3-7` runs on the same push in parallel. Its result doesn't feed into the release. A required status check in branch protection gates the PR merge, but not this post-merge publish. I couldn't check whether branch protection is enabled, because it's a GitHub setting rather than a file.
- There is no `concurrency:` key in `release.yml`. Merge A then merge B gives two runs. If A's `docker` job finishes after B's, `ghcr.io/<repo>:latest` points to A's older code. Deployments that follow `:latest` (`docs/infrastructure.md`) then roll back, possibly past a security fix, while the newest semver tag shows otherwise. Both runs can also compute the same next version in `github-tag-action`.

## Reproduction
Not run, since it needs pushes to the real repository. Read both workflows. `TestSecurity_SUP09_ReleaseGatedOnTestsAndSerialised` in `internal/securitytest/repo_security_sup_test.go` checks for both gaps.

## Impact
Security regression tests don't protect what gets shipped. A broken or regressed gateway image can be published, and `latest` can silently go backwards.

## Recommendation
- Add `on: workflow_call` to `ci.yml`. In `release.yml`, add a `ci` job with `uses: ./.github/workflows/ci.yml`, and make `tag` declare `needs: ci`, so publishing needs a green test run of the same SHA.
- Add `concurrency: { group: release, cancel-in-progress: false }` at the top of `release.yml`, so releases run one at a time in push order.
- Deploy by digest (see SUP-04), so a stale `latest` can't roll production back.
