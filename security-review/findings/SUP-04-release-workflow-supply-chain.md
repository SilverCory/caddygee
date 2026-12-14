# SUP-04: Release workflow gives write tokens to tag-pinned third-party actions and publishes unsigned mutable images

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Likely (read in code, not run) |
| Component | GitHub Actions release and CI |
| Location | `.github/workflows/release.yml:9-11`, `release.yml:27`, `release.yml:43`, `release.yml:58-85`, `.github/workflows/ci.yml:1-14` |
| Affects | master (and every branch, which share the workflows) |
| Attacker | compromised upstream action or maintainer account; anyone who can get a commit merged to master |
| CWE | CWE-829 Inclusion of Functionality from Untrusted Control Sphere |
| Status | Fixed on release (actions pinned by SHA with Dependabot; least-privilege permissions; provenance, SBOM and signed attestation; no latest tag) |

## Summary
`release.yml` grants `contents: write` and `packages: write` at workflow level, so every job gets them, including jobs that run third-party actions pinned only by mutable tags. Every push to master auto-tags, then builds and pushes `ghcr.io/<repo>:latest` with no signature, SBOM or explicit provenance. The deployment docs point Cloud Run at `:latest`. One compromised action tag, or one merged commit, reaches production with nothing to check it against.

## Details
- `release.yml:9-11`: the workflow-level `permissions` block applies `contents: write` and `packages: write` to all three jobs. The `tag` job needs only `contents: write`, `release` the same, and only `docker` needs `packages: write`.
- Third-party actions are pinned by tag, not commit SHA: `mathieudutour/github-tag-action@v6.2` (`:27`) and `ncipollo/release-action@v1` (`:43`), plus `docker/*@v3/v5/v6` and `actions/*@v4/v5`. Anyone who can move those tags runs code with a token that can push tags and commits to this repository and push images to its GHCR package.
- `release.yml:3-7`: release runs on every push to master or main, with no environment gate or required reviewers. `github-tag-action` reads `#major`, `#minor` and `BREAKING CHANGE` from commit messages, so a merged PR also picks the version bump. That isn't injection, but it means merge equals publish.
- `release.yml:65`: `type=raw,value=latest` is pushed on every release. `docs/infrastructure.md` uses `ghcr.io/<owner>/caddygee:latest` as the Cloud Run image, so production follows whatever was pushed last, by tag rather than digest.
- `build-push-action@v6` has no `provenance: mode=max`, no `sbom: true`, and no cosign or attest step. Consumers can't verify that an image came from this workflow.
- `ci.yml` has no `permissions:` block, so its token gets the repository default. That is read-only on repos created after 2023, but it isn't enforced in the file.
- Checked and not a problem: no `${{ github.event.* }}` interpolation in any `run:` step; the only `run:` steps are fixed commands. Triggers are `push` and `pull_request`, not `pull_request_target`. Fork PRs get no secrets. The buildx GHA cache is written only from master pushes, so PR branches can't poison it.

## Reproduction
Not run, since it would need repository and package admin. Verified by reading both workflow files and `docs/infrastructure.md`.

## Impact
A compromised action or maintainer token can publish a backdoored gateway image as `latest`. Deployments that track `:latest` pick it up on the next revision. The gateway holds a service account with access to the config bucket and Firestore and can mint ID tokens, so a backdoored image compromises every tenant.

## Recommendation
- Set `permissions: {}` at workflow level and grant per job: `tag` and `release` get `contents: write`; `docker` gets `contents: read`, `packages: write`, `id-token: write` and `attestations: write`.
- Pin every action to a full commit SHA with a version comment, and let Dependabot update them (`.github/dependabot.yml` with the `github-actions` ecosystem). Add `permissions: contents: read` to `ci.yml`.
- In `build-push-action`, set `provenance: mode=max` and `sbom: true`, then sign with `actions/attest-build-provenance` or `cosign sign` keyless.
- Deploy by digest (`ghcr.io/...@sha256:...`), not `:latest`, and drop the `latest` tag or reserve it for non-production. Put the `docker` job behind a GitHub Environment with required reviewers.
- Regression check: add `zizmor` or `actionlint` with a pinning rule to CI.
