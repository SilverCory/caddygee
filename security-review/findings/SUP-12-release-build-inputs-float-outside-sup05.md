# SUP-12: Release build inputs outside SUP-05's scope still float, and the published image is a fresh rebuild rather than the one CI tested

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | Dockerfile, Dockerfile.test, release workflow `docker` job, CI `e2e` job |
| Location | `Dockerfile:1`, `Dockerfile:4`, `Dockerfile.test:1`, `.github/workflows/release.yml:98-110`, `.github/workflows/ci.yml:194-197`, `integration/image_e2e_test.go:229-244`, `internal/securitytest/repo_security_sup_test.go:245-273` |
| Affects | release |
| Attacker | whoever can move the `docker/dockerfile:1` or `moby/buildkit` tags (Docker Hub account or registry compromise) |
| CWE | CWE-829 Inclusion of Functionality from Untrusted Control Sphere |
| Status | Open |

## Summary
SUP-05 covers the `FROM` images. Three more release inputs still resolve at build time:
- the BuildKit Dockerfile frontend, `# syntax=docker/dockerfile:1`
- the BuildKit daemon image that `setup-buildx-action` starts
- the Go toolchain inside `golang:1.26-alpine`, which ignores `go.mod`'s `toolchain` line

Separately, the release job doesn't publish the image the `e2e` job tested. It runs a second `docker build` with its own tag resolution, so the published image was never tested, and its signed provenance attests the rebuild, whatever those inputs resolved to.

## Details
- **Dockerfile frontend.** `Dockerfile:1` and `Dockerfile.test:1` start with `# syntax=docker/dockerfile:1`. BuildKit pulls that image and runs it as the parser and solver for the whole build: it decides what each `RUN` and `COPY` does. The build log shows `resolve image config for docker-image://docker.io/docker/dockerfile:1` and then `docker.io/docker/dockerfile:1@sha256:572cebbc…`, a digest chosen at build time. `TestSecurity_SUP05_BaseImagesPinnedByDigest` reads only `FROM` lines and skips comment lines (`repo_security_sup_test.go:251`), so it will pass after SUP-05 is fixed with this line still unpinned.
- **BuildKit daemon.** `release.yml:98-99` runs `docker/setup-buildx-action` with no `driver-opts`. It starts a `docker-container` builder from the mutable `moby/buildkit:buildx-stable-1` tag. That daemon runs the build that `docker` then pushes and attests.
- **Go toolchain.** The `golang` images set `GOTOOLCHAIN=local` (`docker run golang:1.26-alpine go env GOTOOLCHAIN` prints `local`). The image binaries are therefore built by whatever Go the `golang:1.26-alpine` tag holds, not the `toolchain go1.26.12` that CI and govulncheck use. Today both are go1.26.12, which I checked with `go version` on the binaries copied out of a fresh build. A stale or cached builder, for example Cloud Build's `--cache-from :latest` (SUP-07) or a local build, would silently ship an older stdlib than the one govulncheck passed.
- **Rebuild, not promotion.** The `e2e` job builds its own image (`image_e2e_test.go:237-238`, `docker build -t caddygee-e2e:<nanos> .`) and deletes it after the test. The release `docker` job (`release.yml:101-110`) builds again from the same commit. Every floating input above, plus the `FROM` tags from SUP-05, is resolved twice, at least the length of the CI run apart. The test exercised one artifact, and a different one was signed and published.

## Reproduction
```bash
docker build -t caddygee-review2-sup .   # log: "#2 resolve image config for docker-image://docker.io/docker/dockerfile:1"
docker run --rm --entrypoint sh golang:1.26-alpine -c 'go version; go env GOTOOLCHAIN'
#   go version go1.26.12 linux/amd64
#   local
```

`TestSecurity_SUP12_BuildFrontendAndBuilderPinned` and `TestSecurity_SUP12_ReleasePublishesTestedImage` (`internal/securitytest/security_sup2_test.go`) fail today.

## Impact
A compromised or retagged frontend or BuildKit image controls the build output. It can add code to the gateway binaries without any change in this repository. The SBOM and provenance would describe that output faithfully, so neither would raise an alarm. A toolchain mismatch ships a stdlib that govulncheck never checked. The likelihood is low: the publishers are Docker Inc. and the Go team.

## Recommendation
- Pin the frontend by digest (`# syntax=docker/dockerfile:1.x@sha256:…`), or remove the line, since nothing in either Dockerfile needs features beyond the built-in frontend. Extend the SUP-05 test to read `# syntax=` directives.
- Give `setup-buildx-action` `driver-opts: image=moby/buildkit:v0.x.y@sha256:…`, or use `driver: docker`.
- Pin the builder to the toolchain patch (`golang:1.26.12-alpine@sha256:…`), or set `ENV GOTOOLCHAIN=go1.26.12+auto` in the builder stage so `go.mod` governs it.
- Build the image once. Have `e2e` test it with `CADDYGEE_E2E_IMAGE` (already supported), push it by digest, and have the release job promote and attest that digest instead of rebuilding.
