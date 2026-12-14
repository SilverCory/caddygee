# Security review brief, round 2

This brief is shared by every reviewer in the second review. Read it in full, then read [BRIEF.md](BRIEF.md) (round 1) for the system overview, trust boundaries and the list of things to look for: all of it still applies, apart from what this brief changes.

## What changed since round 1

Round 1 reviewed master and two open PRs. Its fixes are on the `release` branch, which also merged both PRs. The fixes added a lot of new code, so treat it as a new system:

- **Tenant isolation:**
  - Fragment policy: `cmd/caddygee-server/fragment_policy.go`.
  - Path and audience ownership: `ownership.go`. Each fragment is wrapped in a `handle` block for its prefixes, and the `caddygee_project` variable is set for it.
  - Modules scope data by that variable, including API keys, KVM, quota and ID token audiences: `modules/apigeecompat/tenant.go`.
- **Deploy server:**
  - The admin API authorises callers (`admin_auth.go`) and listens on 127.0.0.1.
  - Caddy's admin API is on a Unix socket.
  - Deploys take a lock object in the bucket (`deploy_lock.go`).
  - Fragments that don't load are left out (`mergeLoadable`).
  - New commands: `caddygee-server check` and `migrate`.
- **Gateway:**
  - The `reject_ambiguous_path` path guard and a fixed-schema `access_log`.
  - A new `when` condition parser and evaluator: `internal/condition`, `condition_eval.go`.
  - Exact base-path product matching: `internal/basepath`.
  - LRU key caches: `ttl_cache.go`.
  - Developer status checks.
  - `verify_jwt` claim checks and `verify_google_idtoken` email allowlists.
- **Transpiler:**
  - Fails closed on unsupported policies and conditions (`--skip-policy`).
  - Quotes every value.
  - Maps PreFlow, PostFlow, TargetEndpoint flows, response steps and RouteRules in Apigee order.
- **CLI:** `caddygee-cli consumers` (`internal/apikeys`) syncs products, apps and keys into Firestore and Secret Manager.
- **CI and release:**
  - Pinned actions and govulncheck.
  - Fuzzing.
  - A Docker image end-to-end test (`integration/image_e2e_test.go`).
  - A release workflow with provenance.

The round 1 findings and their status are in [README.md](README.md) and `findings/`. The rules the fixes follow are in [docs/security-standards.md](../docs/security-standards.md).

## Code in scope

The `release` branch, checked out read-only in this worktree: `/home/cory/Documents/Workspaces/caddygee-review2` (branch `security/review-2`). Read the files on disk.

Out of scope: `terraform/` and `.claude/`.

## What to look for

1. **New issues** in every line of your area, as in round 1, and in how your area connects to the others.
2. **Incomplete or broken fixes.** For every round 1 finding in your area marked fixed, check that the fix holds:
   - against variations of the original attack
   - at the edges of the new code
   - in what it trusts

   Log a bypass as a new finding that names the old ID in its Summary. Don't edit round 1 finding files.
3. **Regressions** the fixes introduced:
   - new fail-open paths
   - denial of service, such as `mergeLoadable` running `caddy validate` once per fragment, the deploy lock, or cache sizes
   - inconsistencies between the transpiler, the fragment policy and the runtime modules

Don't log:
- round 1 findings that are known and unfixed, unless you find a new angle that changes the severity
- The bucket is trusted: only `/deploy` and the operator's deployment pipeline write to it. Don't log issues that need direct write access to the bucket.

## How to work

The rules in BRIEF.md apply, with these changes:

- **The worktree is yours to read.** Don't modify non-test code. Don't `git checkout`, switch branches, stash, commit or push. The lead commits.
- **Scratch work** goes under `/tmp/claude-1000/-home-cory-Documents-Workspaces-caddygee/5aa3a0ca-ede2-4566-afa6-f929f74e098b/scratchpad/review2-<AREA>/`.
- **Firestore emulator:** run it as container `fs2-<AREA>` on your port below, and stop it when done. Tests that need it skip when `FIRESTORE_EMULATOR_HOST` is unset.
- **Integration tests:** `go test -tags integration ./integration/ -run <Name>`. They build their own binaries.
- **Docker** is available if you need the image (`docker build -t caddygee-review2-<area> .`). Remove your images afterwards.

| Area | Next ID in the area | Emulator port |
|---|---|---|
| SRV | next free SRV number | 8711 |
| AUTH | next free AUTH number | 8712 |
| POL | next free POL number | 8713 |
| TRN | next free TRN number | 8714 |
| CLI | next free CLI number | 8715 |
| SUP | next free SUP number | 8716 |
| SYS | next free SYS number | 8717 |

## Writing findings

Write findings to `/home/cory/Documents/Workspaces/caddygee-review2/security-review/findings/`, in the structure BRIEF.md gives, with these changes:

- `Affects` is `release`.
- `Status` is `Open`. The lead files each finding as a draft security advisory, not in this directory, until it is fixed.
- Number from your area's next free ID.

## Tests for your findings

After the review, write a test for each of your findings, following [TESTING-BRIEF.md](TESTING-BRIEF.md) conventions, with these changes:

| Item | Rule |
|---|---|
| Files | Name the test file for the component under test, e.g. `ownership_test.go`, in the package's directory, or in `integration/` with `//go:build integration`. Only edit files named for your area |
| Unfixed findings | The test does not go in the tree. Give it to the lead with the finding, to attach to its draft security advisory |
| Verify | Run it against the code: it must fail with a message saying what's insecure. It joins the tree in the fix PR, where it must pass |
| Fuzz targets | Add `Fuzz<Thing>` targets that hold a security invariant for your area's new code, with seeds. Name them distinctly from existing ones (`grep -rn "func Fuzz"`) |

Then spend real effort trying to break your area further: fuzzing, odd inputs, and combinations across components. Log and test anything new the same way.

## Report back

Reply tersely with:
- one line per finding file: `filename — severity — title`
- one line per test: `TestName → ID, verified failing when open: yes/no`
- each fuzz target, and the invariant it holds
- concerns you couldn't verify, and anything that belongs to another area
