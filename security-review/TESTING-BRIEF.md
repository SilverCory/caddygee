# Attack testing brief

This stage turns each finding into an automated test, and then tries to break the system further. Read [BRIEF.md](BRIEF.md) first: its threat model and rules still apply, apart from the changes below.

## Where to work

Work in the worktree `/home/cory/Documents/Workspaces/caddygee-security`, which is on branch `security/review` and based on master. Don't touch `/home/cory/Documents/Workspaces/caddygee`.

- **You may add:**
  - test files (`*_test.go`)
  - test data under `testdata/security/<AREA>/`
  - fuzz corpora under `testdata/fuzz/`
- **Don't change non-test code.** These tests describe how the code should behave; fixing it is a later stage.
- **Don't commit, push, switch branches or stash.** The lead commits.
- **Other reviewers work in the same worktree at the same time.** Only create or edit files named for your area. Never run `go mod tidy`, and don't edit `go.mod`.
- **Firestore emulator:** same rules as before (container `fs-<AREA>`, your old port).

## Conventions

| Item | Rule |
|---|---|
| Unit tests | `<package dir>/security_<area>_test.go`, e.g. `modules/apigeecompat/security_pol_test.go` |
| Integration tests | `integration/security_<area>_test.go`, with `//go:build integration` |
| Test names | `TestSecurity_<ID>_<WhatIsChecked>`, e.g. `TestSecurity_TRN01_NewlineInHeaderValueCannotAddRoute`. Drop the hyphen from the ID |
| Open findings | The first line of the test is `securitytest.Open(t, "<ID>")` (package `caddygee/internal/securitytest`) |
| Assertion | Assert the secure behaviour the finding's Recommendation describes, not today's behaviour. The test must fail against today's code when run with `CADDYGEE_SECURITY_RUN_OPEN=1`, and pass once the fix is in |
| Firestore | Tests that need it skip when `FIRESTORE_EMULATOR_HOST` is unset |
| Fuzz tests | `Fuzz<Thing>` in the package's `security_<area>_test.go`, with a seed corpus via `f.Add`. Each must hold a security invariant, for example "an emitted Caddyfile always adapts, and has exactly one route per proxy endpoint" or "a condition the evaluator can't fully parse is never true". Plain `go test` runs the seeds; CI will also run each fuzz target for a short time |
| Speed | Unit tests should be fast. Prefer unit tests over the integration harness where the finding can be shown at that level |
| Untestable findings | Some can't be tested in Go, such as docs, IAM, or GCP behaviour. Say so in your report and suggest a CI check instead (e.g. a test that parses `.github/workflows/*.yml`) |

Code that only exists on a PR branch (#10 `fix/verify-api-key-base-path`, #11 `feat/consumers-sync`) doesn't compile on master. Write those tests under `security-review/_pending-tests/<branch-name>/<path as it would be in the repo> (all since moved into the tree on `release`)`, then check they compile and fail by copying them into a temporary `git worktree` of that branch under your scratch dir. Remove the worktree afterwards.

## Verify every test

1. Run `go test ./<pkg>/ -run TestSecurity_<ID>`. It must pass, by being skipped.
2. Run `CADDYGEE_SECURITY_RUN_OPEN=1 go test ./<pkg>/ -run TestSecurity_<ID>`. It must fail, and the failure message must say what's insecure.
3. A test that passes in step 2 means either the finding is wrong or the test doesn't detect it. Fix the test, or report the finding as not reproducible.

For integration tests, add `-tags integration` and target the `./integration/` package.

## Then try to break it

Once your findings are covered, spend real effort looking for **new** issues in your area: fuzzing, odd inputs, combinations, and the gaps between components. Write each new issue as a findings file the same way as in the review, continuing your area's numbering, together with its test.

## Report back

Reply with:
- each test name → the finding it covers, and whether it was verified to fail when run as open
- findings you couldn't test, and why
- any new finding files
