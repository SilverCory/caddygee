# Security review brief

This brief is shared by every reviewer. Read it in full before starting.

## The system

caddygee is a Caddy-based API gateway that replaces Apigee. It runs on Cloud Run in its own GCP project. Several other projects ("tenants") deploy proxies to one shared gateway.

- **CLI (`cmd/caddygee`, `internal/apigee`, `internal/transpiler`, `internal/condition`).** `caddygee-cli` transpiles an Apigee bundle (`apiproxy/` XML plus resources) into a Caddyfile fragment, and `merge` joins fragments together. `deploy` (`internal/deployclient`) POSTs fragments to the gateway's `/deploy` with a Google ID token.
- **Deploy server (`cmd/caddygee-server`).** Runs next to Caddy in the same container (`entrypoint.sh`, `Dockerfile`), and Caddy reverse-proxies `/deploy` to it. It authenticates the caller from the ID token's email and checks an allowlist. Fragments are stored in GCS at `<CONFIG_BUCKET>/<project-id>/<service>.caddyfile`. On each change it validates the fragment, merges every fragment, validates the result, then `POST localhost:2019/load`s it into Caddy's admin API. It also syncs from GCS on cold start and periodically (`sync.go`), and serves an API key admin API (`apikeys.go`).
- **Caddy modules (`modules/apigeecompat`).** These implement Apigee policies at request time:
  - `flow_state`, `when`
  - `verify_api_key`, `verify_jwt`, `verify_google_idtoken`, `google_auth`
  - `assign_message`, `extract_vars`, `raise_fault`, `cors`
  - `quota`, `spike_arrest`, `kvm`
  - `service_callout`, `javascript_callout`
  - debug tokens
  - `firestore_app`, the Firestore client shared by the other modules

  Data comes from Firestore: `api_keys`, `apps`, `api_products`, KVMs and quota counters.
- **CI and release:**
  - `.github/workflows/ci.yml` and `release.yml`
  - `Dockerfile`, `Dockerfile.test`, `cloudbuild.yaml`, `Makefile`

  Images are published to GHCR.

Trust boundaries to keep in mind:
- **Internet clients:** untrusted. They control method, path, query, headers and body, including `X-Forwarded-*`.
- **Tenants:** partly trusted. A tenant may deploy proxies under its own project, but must not be able to:
  - affect another tenant's routes or keys
  - read or write another tenant's data
  - reach the admin API
  - run code on the gateway
  - widen its own access
- **Bundle authors:** their XML, JavaScript and resources are transpiled by the CLI in someone's CI, then run on the gateway.
- **The gateway's service account:** has access to the config bucket, Firestore, possibly Secret Manager, and can mint ID tokens.

## Code in scope

| Code | How to read it |
|---|---|
| Working tree on `fix/preflow-scope` (master plus the uncommitted PreFlow scoping fix) | The files on disk. Don't modify them |
| PR #10, `fix/verify-api-key-base-path` | `git diff master...fix/verify-api-key-base-path`, `git show fix/verify-api-key-base-path:<path>` |
| PR #11, `feat/consumers-sync` (`caddygee-cli consumers`, `internal/apikeys`) | `git diff fix/verify-api-key-base-path...feat/consumers-sync`, `git show feat/consumers-sync:<path>` |

Out of scope:
- `terraform/`, an old unused revision
- `.claude/`
- `testdata/`, except as test input

Already known, so don't log these again:
- **K-1:** PreFlow routes were unscoped and sorted after flow routes, so PreFlow policies never ran (GHSA-jwh6-crp5-pg6r). It's fixed in the working tree. Do review the fix itself for anything it missed.
- **K-2:** `verify_api_key` matched products against the rewritten request path, so one proxy's key could be accepted by another. PR #10 fixes it. Do review that fix too.

## How to work

- **Read every line of your area,** not samples. Then follow how your area connects to the others: who calls it, with what input, and what it trusts.
- **Verify before logging.** Read the exact code path. Where practical, prove it with a small Go test or program, `curl`, or `caddy adapt` / `caddy validate` (build Caddy with `go build -o <scratch>/caddy ./cmd/caddy`).
- **Don't change the code under review.** Put scratch programs and PoCs under `/tmp/claude-1000/-home-cory-Documents-Workspaces-caddygee/5aa3a0ca-ede2-4566-afa6-f929f74e098b/scratchpad/review-<your-area>/`.
- **Mind the shared resources.** Other reviewers run at the same time:
  - Don't `git checkout`, switch branches, stash, commit or push.
  - Don't run `go mod tidy`.
  - If you need the Firestore emulator, run it as a container named `fs-<your-area>` with `docker run -d --rm --name fs-<your-area> -p <port>:<port> gcr.io/google.com/cloudsdktool/google-cloud-cli:emulators gcloud emulators firestore start --host-port=0.0.0.0:<port>`, using your area's port below, and stop it when you're done.
- **Integration tests** run with `go test -tags integration ./integration/ -run <Name>`. `integration/harness_test.go` starts a real gateway with a fake GCS and `CADDYGEE_BYPASS_AUTH=1`.
- **No outside network calls,** except the Go module proxy and `vuln.go.dev`, which only the supply-chain reviewer uses.
- **Never mention any employer, company, real API names, or other repositories** in findings. This repository is a personal open-source project. Use generic examples: `orders`, `payments`, `my-project`, `example.com`.

Look beyond the obvious:
- authentication and authorization bypass
- injection into Caddyfile, JSON, headers, JavaScript or log output
- multi-tenant isolation
- SSRF
- path normalisation and encoding (`%2F`, `..`, `//`, case, trailing slashes)
- matcher and condition translation that ends up more permissive than Apigee
- fail-open on errors or missing configuration
- time-of-check versus time-of-use and races
- caches: key collisions and poisoning
- resource exhaustion: body size, regexes, unbounded maps, goroutines, JavaScript loops
- crypto: algorithm confusion, `alg: none`, key-type mismatch, `aud`/`iss`/`exp`/`nbf`, JWKS fetching and caching
- timing comparisons
- secrets in logs or errors
- debug features usable in production
- unsafe defaults
- error messages that leak information
- the container user and filesystem permissions
- dependency CVEs

Also log real but low-severity hardening gaps.

## Writing findings

Write one file per issue in `/home/cory/Documents/Workspaces/caddygee/security-review/findings/`, named `<AREA>-<NN>-<short-slug>.md`. For example, `SRV-03-allowlist-case-sensitive.md`. Number from 01 within your area.

Unfixed findings are filed as draft security advisories rather than committed. Their file joins `security-review/findings/` in the PR that fixes them.

Use this exact structure. No YAML frontmatter, and no heading deeper than `###`.

```markdown
# <AREA>-<NN>: <one-line title>

| Field | Detail |
|---|---|
| Severity | Critical / High / Medium / Low / Informational |
| Confidence | Confirmed (reproduced) / Likely (read in code, not run) / Possible |
| Component | e.g. caddygee-server /deploy |
| Location | `path/to/file.go:123` (and others) |
| Affects | master, fix/preflow-scope, #10, #11 (whichever apply) |
| Attacker | e.g. unauthenticated internet client / tenant with deploy rights / bundle author |
| CWE | CWE-nnn Name |
| Status | Open |

## Summary
Two or three sentences: what is wrong and why it matters.

## Details
The code path, quoting short snippets with `file:line`.

## Reproduction
Exact steps, test code or commands, and what you observed. If you didn't run it, say so.

## Impact
What an attacker gains, and any preconditions.

## Recommendation
The specific fix, and the test that would catch a regression.
```

Base severity on the realistic impact on a gateway shared by tenants and exposed to the internet. Don't inflate it.

## Your report back

When you're done, reply with a short list: one line per finding file (`filename — severity — title`). Also list any concern you couldn't verify, and anything you noticed that belongs to another area, so it can be cross-checked.
