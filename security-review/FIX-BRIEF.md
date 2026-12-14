# Fix brief

This brief is for fixing security findings on the `release` branch. Read it in full, then [BRIEF.md](BRIEF.md) for the threat model, then [../docs/security-standards.md](../docs/security-standards.md) for the rules every change must follow.

## Where to work

Each fixer has its own branch, cut from `release`, and its own worktree. Work only in yours.

- **Commit on your branch.** Make one commit per finding, or one per closely related group. Don't push, merge, rebase, switch branches, or touch other worktrees.
- **Commit messages:** a short imperative subject (`fix: ...`), then a body explaining what was wrong and what changed. End each one with:

  ```
  Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>
  Claude-Session: https://claude.ai/code/session_0171SNyNCY8Esf92KhBzYHZX
  ```

- **Firestore emulator:** run it as a container named `fs-<branch>` on your assigned port, and stop it when you're done.
- **No employer references:** never mention any employer, company, real API names or other repositories. Use generic names: `orders`, `payments`, `my-project`, `example.com`.

## How to fix a finding

1. **Read first.** Read the finding (the draft security advisory, or its file in `security-review/findings/`), its reproduction test, and the code.
2. **Fix it at the root, failing closed.** Anything the gateway can't fully understand or enforce must be rejected: at transpile time, at deploy time, or by refusing the request. It must never be skipped, matched broadly, or treated as true.
3. **Add its tests.** Add the finding's reproduction test to the tree and make it pass. If a test asserts something the right fix doesn't do, change the test and explain why in your report. Never weaken a test to make it pass.
4. **Add tests** for any case the existing tests miss, including tests that legitimate input still works.
5. **Publish the finding.** Add its file to `security-review/findings/` with `| Status | Fixed on release (<one-line summary>) |`, and run `security-review/index.sh`.
6. **Update the docs** (`docs/`, `README.md`) for any behaviour change, following the Documentation Standard in the user's CLAUDE.md: tables for structured data, short sentences, no headings deeper than `###`.
7. **Run, before every commit:**
   - `gofmt -l` on the files you changed
   - `go vet ./...` and `go vet -tags integration ./integration/`
   - `go test -race -count=1 ./...` with `FIRESTORE_EMULATOR_HOST` set
   - `go test -tags integration -count=1 ./integration/`
   - `go test ./internal/securitytest/`, which fails if any file names a finding with no file in `security-review/findings/`

   Everything must pass. Existing behaviour that tests rely on can change only when the finding requires it. Say so in your report.

## Report back

Reply with:
- each finding, what you changed, and the commit
- every behaviour change that could affect existing proxies, deployments or operators
- anything you couldn't fix fully, and what's left
