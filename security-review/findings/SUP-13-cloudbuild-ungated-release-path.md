# SUP-13: cloudbuild.yaml is a second build-and-deploy path that skips every gate SUP-04 and SUP-09 added to the release workflow

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | cloudbuild.yaml, `make cloud-build` |
| Location | `cloudbuild.yaml:1-54`, `Makefile:55-59`, `README.md:314` |
| Affects | release |
| Attacker | n/a (gate bypass); anyone who can start the Cloud Build trigger or run `make cloud-build` against the gateway project |
| CWE | CWE-693 Protection Mechanism Failure |
| Status | Open |

## Summary
SUP-09 was fixed by making `release.yml` call the full CI workflow before it tags or publishes. SUP-04 was fixed with provenance, an SBOM and an attestation. `cloudbuild.yaml` builds and deploys the gateway straight to Cloud Run, and does none of that. It runs only plain `go test ./...`. Then it builds the image, pushes it as `:latest`, and deploys it, with no integration, image end-to-end, Firestore-backed, fuzz or govulncheck gate, and no attestation. `make cloud-build` uploads the local working tree, uncommitted changes included, and tags the image with the HEAD commit's SHA. The README still lists it next to the GHCR release.

## Details
- `cloudbuild.yaml:3-6`: the only gate is `go test ./...`, with no `-race` and no `-tags integration`. No Firestore emulator runs, so every Firestore-backed `TestSecurity_*` test skips: SRV, POL and AUTH tenant isolation, API key scoping. govulncheck doesn't run, and neither does the image end-to-end test (`TestImageE2E`).
- `cloudbuild.yaml:15-33`: builds `--cache-from :latest` (SUP-07) and pushes `${_IMAGE}:latest`, the mutable tag SUP-04 removed from GHCR. Nothing records provenance, SBOM or attestation.
- `cloudbuild.yaml:36-54`: `gcloud run deploy` of the result to the production service, with `_ENVIRONMENT_NAME: prod` by default.
- `Makefile:55-59`: `gcloud builds submit … --substitutions SHORT_SHA=$(git rev-parse --short HEAD) .` uploads the working directory as it is on disk. Uncommitted and untracked source goes into a production image tagged with a commit SHA that doesn't describe it.
- `docs/security-standards.md` requires "the security tests, short fuzz runs, `govulncheck` … all pass before merge", and the README says the image is published "only if" CI passes. Both describe only the GitHub path.

## Reproduction
Not run: it needs a GCP project. I read `cloudbuild.yaml` and the Makefile, and compared them with `release.yml`. `TestSecurity_SUP13_CloudBuildDeployIsGatedOrRemoved` (`internal/securitytest/security_sup2_test.go`) fails today.

## Impact
An operator following the README's Docker section, or a Cloud Build trigger set up from this file, can put into production a build that fails the security tests, has a reachable vulnerability, or contains uncommitted code. The image carries no attestation to check it against. Whoever can start the build already has deploy rights to the gateway project, so this weakens the gates rather than opening access.

## Recommendation
- Delete `cloudbuild.yaml` and `make cloud-build`, and deploy only GHCR release digests that pass `gh attestation verify` (see SUP-14).
- Or, if Cloud Build must stay, reduce it to a deploy step that takes an already released, attested digest. If it must build, run `.github/scripts/govulncheck.sh`, `go test -race`, and the Firestore and integration suites first, and refuse a dirty tree.
- Regression test: `TestSecurity_SUP13_CloudBuildDeployIsGatedOrRemoved`.
