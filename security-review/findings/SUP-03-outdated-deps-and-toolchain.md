# SUP-03: Reachable vulnerabilities in the Go toolchain and indirect deps, and no vulnerability scanning in CI

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (govulncheck output) |
| Component | Dependencies / Go toolchain / CI |
| Location | `go.mod:3`, `go.mod:96`, `go.mod:157-174`, `go.mod:184`, `.github/workflows/ci.yml:16-18`, `Dockerfile:4` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (DoS); malicious upstream or tenant (some items) |
| CWE | CWE-1395 Dependency on Vulnerable Third-Party Component |
| Status | Fixed on release (toolchain go1.26.12, Caddy 2.11.9 and patched modules; govulncheck blocks CI, with go-jose v3 justified in .github/govulncheck-exceptions) |

## Summary
`govulncheck ./...` (and with `-tags integration`, which gives the same set) reports 13 reachable vulnerabilities across 5 modules plus the standard library. Most are DoS-class bugs in the HTTP path the gateway serves. Nothing in CI runs `govulncheck`, and `go.mod` pins only `go 1.26.0`, so CI tests on the oldest 1.26 patch while the image floats on `golang:1.26-alpine`.

## Details
Results from `go run golang.org/x/vuln/cmd/govulncheck@latest ./...` (x/vuln v1.11.0), local toolchain go1.26.10, on 2026-12-12:

| ID | Module / package | Found | Fixed | Reachable via |
|---|---|---|---|---|
| GO-2026-6859 (CVE-2026-97054) | stdlib net/http | go1.26.10 | go1.26.11 | HTTP/1 server panic, MaxBytesReader header race. Every Caddy listener |
| GO-2026-7052 (CVE-2026-97047) | stdlib net/http, x/net | go1.26.10, x/net v0.61.0 | go1.26.12, x/net v0.64.0 | ReverseProxy CPU on many trailers from a malicious upstream; `service_callout`, `reverse_proxy` |
| GO-2026-7051 | stdlib net/http, x/net | go1.26.10, x/net v0.61.0 | go1.26.12, x/net v0.64.0 | IDNA CPU, HTTP client paths |
| GO-2026-7049 (CVE-2026-97053) | stdlib net/http | go1.26.10 | go1.26.12 | HTTPS-proxy connection pooling. Only with an `https://` proxy configured |
| GO-2026-7039 | stdlib mime/multipart | go1.26.10 | go1.26.12 | Memory pinning on multipart parsing |
| GO-2026-7037 | stdlib net/http | go1.26.10 | go1.26.12 | Media-type parsing allocations |
| GO-2026-6975 | go.opentelemetry.io/otel | v1.46.0 | v1.47.0 | W3C baggage parsing amplification. Only if a fragment enables `tracing` |
| GO-2026-6974 | otel/sdk, otel/sdk/log, otel/trace | v1.46.0 / v0.22.0 | v1.47.0 | Attribute length-limit bypass |
| GO-2026-6865 (CVE-2026-116591) | github.com/klauspost/compress | v1.20.1 | v1.20.2 | Panic on two-block frames; Caddy `encode` |
| GO-2026-6810 | github.com/go-jose/go-jose/v4 | v4.1.5 | v4.1.6 | `verify_jwt`. Reproduced in SUP-02 |
| GO-2026-6810/6811/6812/6813 | github.com/go-jose/go-jose/v3 | v3.0.5 | none | Pulled in by Caddy's PKI/ACME deps. Traces go through Caddy internals, not request JWT parsing |

Versions behind latest on the module proxy, security-relevant only:

| Module | In go.mod | Latest |
|---|---|---|
| Go toolchain | `go 1.26.0`, no `toolchain` line | go1.26.12 |
| github.com/caddyserver/caddy/v2 | v2.11.7 | v2.11.9. No vuln.go.dev entries affect v2.11.7; the last fix was in v2.11.5 |
| github.com/go-jose/go-jose/v4 | v4.1.5 | v4.1.9 |
| golang.org/x/net | v0.61.0 | v0.65.0 |
| golang.org/x/crypto | v0.58.0 | v0.61.0. No reachable vulns reported |
| google.golang.org/grpc | v1.84.0 | v1.86.0. No reachable vulns reported |
| github.com/dop251/goja | 2026-10-13 pseudo-version | 2026-12-11 pseudo-version |

golang-jwt and otto aren't used. `feat/consumers-sync` only promotes `gopkg.in/yaml.v3 v3.0.1` to a direct dependency, which is not affected by CVE-2022-28948 (fixed in v3.0.0). `go mod verify` passes.

On the toolchain: `actions/setup-go` with `go-version-file: go.mod` installs exactly 1.26.0, because there is no `toolchain` directive. This is setup-go's documented behaviour; I did not run the workflow. CI therefore tests and builds against a Go release with every 1.26.x stdlib fix missing. The release image uses `golang:1.26-alpine` (`Dockerfile:4`), which picks up whatever patch is current when it builds. A published image never gets stdlib fixes until the next push to master triggers a rebuild.

## Reproduction
```bash
go run golang.org/x/vuln/cmd/govulncheck@latest ./...
go run golang.org/x/vuln/cmd/govulncheck@latest -tags integration ./...
```
Both exit with status 3 and report the IDs above. Full output: `scratchpad/review-SUP/vuln.txt` and `vuln-int.txt`.

## Impact
Mostly remote DoS of the shared gateway: a process panic (GO-2026-6859, GO-2026-6865) or CPU and memory amplification. A crash takes down every tenant on that instance. The rest need a malicious upstream or tenant-enabled features.

## Recommendation
- `go get golang.org/x/net@latest github.com/klauspost/compress@v1.20.2 go.opentelemetry.io/otel@v1.47.0 go.opentelemetry.io/otel/sdk@v1.47.0 go.opentelemetry.io/otel/trace@v1.47.0 go.opentelemetry.io/otel/sdk/log@latest github.com/go-jose/go-jose/v4@latest github.com/caddyserver/caddy/v2@v2.11.9`.
- Add `toolchain go1.26.12` to `go.mod` so CI and local builds use a patched stdlib. Pin the builder image to the same patch (`golang:1.26.12-alpine@sha256:...`).
- Add a CI job running `govulncheck ./...` that fails on reachable findings. Add a scheduled weekly workflow that runs it and rebuilds the image, so fixes reach released images without waiting for a code change.
