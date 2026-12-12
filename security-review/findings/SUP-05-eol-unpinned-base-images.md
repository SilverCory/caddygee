# SUP-05: Runtime image is based on end-of-life Alpine 3.21, and no base image is pinned by digest

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | Dockerfile, Dockerfile.test, cloudbuild.yaml |
| Location | `Dockerfile:4`, `Dockerfile:42-44`, `Dockerfile.test:10`, `cloudbuild.yaml:3`, `cloudbuild.yaml:15`, `cloudbuild.yaml:36` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | n/a (exposure to unpatched OS packages; registry tag tampering) |
| CWE | CWE-1104 Use of Unmaintained Third Party Components |
| Status | Open |

## Summary
The final stage is `FROM alpine:3.21`. Alpine 3.21's support window ended on 2026-11-01, so `ca-certificates`, `tzdata`, musl and busybox in the image no longer get security updates. Every base and builder image is referenced by a mutable tag, so builds aren't reproducible and a retagged upstream image goes in unnoticed.

## Details
- `Dockerfile:42`: `FROM alpine:3.21`. Alpine branches get about two years of security support. 3.21 was released in December 2024, and its EOL is listed as 2026-11-01. I took that date from Alpine's published schedule and didn't check it online, because this review allows no outside network.
- `Dockerfile:44`: `apk add --no-cache ca-certificates tzdata`, with no `apk upgrade`. Package fixes released after the base tag was cut are never picked up.
- `Dockerfile:4`, `Dockerfile.test:10`, `cloudbuild.yaml:3`: `golang:1.26-alpine`. `cloudbuild.yaml:15` and `:36` use `gcr.io/cloud-builders/docker` and `cloud-sdk:slim` with no tag at all. No `@sha256:` pins anywhere.
- The Go binaries are static (`CGO_ENABLED=0`), so musl CVEs don't reach them. What is exposed is busybox/`sh`, which `entrypoint.sh` runs, and the CA bundle, which every outbound TLS call trusts.

## Reproduction
Not run. Read the Dockerfiles and compared against the Alpine release schedule.

## Impact
Low today. The binaries are static and the shell isn't reachable from requests. However, the CA trust store and busybox in production stop getting fixes. A tag-based supply-chain substitution of `golang:1.26-alpine` would compile into the gateway binaries without any diff in this repository.

## Recommendation
- Move the runtime stage to a supported base, either `alpine:3.23` or, better, `gcr.io/distroless/static-debian12:nonroot` (see SUP-06 for removing the shell dependency). Pin it as `image:tag@sha256:<digest>`.
- Pin `golang:1.26.12-alpine@sha256:...` and the Cloud Build step images by digest. Let Dependabot or Renovate (`docker` ecosystem) bump the digests.
- Add an image scan (`trivy image` or `grype`) to the release job that fails on fixable High and Critical findings.
