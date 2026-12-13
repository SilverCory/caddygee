# SUP-14: Released images keep floating `0` and `0.x` tags, and the documented attestation check accepts any workflow in the owner's account

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | Release workflow `docker` job; image verification in README and infrastructure docs |
| Location | `.github/workflows/release.yml:81-89`, `.github/workflows/release.yml:66-75`, `README.md:319`, `docs/infrastructure.md:96` |
| Affects | release |
| Attacker | anyone who can run a workflow in the repository, or in any other repository owned by the same account (a collaborator, a stolen maintainer token, a compromised action used on any branch) |
| CWE | CWE-345 Insufficient Verification of Data Authenticity |
| Status | Open |

## Summary
SUP-04's fix removed `latest` but kept `type=semver,pattern={{major}}` and `{{major}}.{{minor}}`. While releases are `0.x`, `:0` moves on every release, as `latest` did. Every tag, including the full version, can be overwritten in GHCR. The README's check, `gh attestation verify … --owner SilverCory`, passes for an attestation from any workflow, branch or repository under that account. It doesn't show that `release.yml` on `master` built the image. So an image pushed over a version tag from a branch workflow, and attested there, passes the documented check.

## Details
- `release.yml:87-89` publishes `{{version}}`, `{{major}}.{{minor}}` and `{{major}}`. With `0.10.0`, those are `0.10.0`, `0.10` and `0`. `:0` points at the newest release, whatever it is, so pinning to it gives the same mutable behaviour SUP-04 was about.
- GHCR tags are mutable. `ci.yml` runs on a push to any branch (`ci.yml:4-6`) from that branch's own copy of the workflow. Outside fork pull requests, a job's `permissions:` block can ask for `packages: write`, `id-token: write` and `attestations: write`. A branch that edits a workflow can therefore push `ghcr.io/silvercory/caddygee:0.10.0` and attest it with `actions/attest-build-provenance`.
- `README.md:319` documents `gh attestation verify oci://ghcr.io/silvercory/caddygee:<version> --owner SilverCory`. `--owner` checks only that the signing certificate came from a workflow under that account. It doesn't check repository, workflow file, ref or event, so the branch-built attestation above verifies.
- `docs/infrastructure.md:96` lets the Terraform `image` be "by version or digest", with a version tag in its example. A version tag is re-resolved on every Cloud Run deploy.
- SUP-04 also recommended putting the `docker` job behind a GitHub Environment with required reviewers. `release.yml:66-75` has no `environment:`. That wouldn't stop a branch workflow from asking for `packages: write` anyway, because `GITHUB_TOKEN` scopes aren't tied to environments. Strict verification is the control that matters.

## Reproduction
Not run: it needs pushes to the GitHub repository. I read the workflow and the README. `gh` isn't installed here, so the flag names in the recommendation come from the GitHub CLI manual, not from running it. `TestSecurity_SUP14_NoFloatingTagsAndStrictVerification` (`internal/securitytest/security_sup2_test.go`) fails today.

## Impact
If a branch workflow or credential with repository write access is compromised, it can replace a released version that deployments resolve by tag. The documented verification still passes. Production then runs the attacker's image on the gateway's service account. That needs write access to the repository, so the gap is between "can push a branch" and "can release to production". It does not open access to an outsider.

## Recommendation
- Drop the `{{major}}` and `{{major}}.{{minor}}` tags, or wait until 1.0 to add them, and document deploying by digest only.
- Document verification as `gh attestation verify oci://ghcr.io/silvercory/caddygee@sha256:<digest> --repo SilverCory/caddygee --signer-workflow SilverCory/caddygee/.github/workflows/release.yml --source-ref refs/heads/master`, and run that check in the deploy pipeline before it changes the Cloud Run image.
- Protect `.github/workflows/` with CODEOWNERS and a ruleset requiring review, so a branch can't quietly add a workflow that publishes.
- Regression test: `TestSecurity_SUP14_NoFloatingTagsAndStrictVerification`.
