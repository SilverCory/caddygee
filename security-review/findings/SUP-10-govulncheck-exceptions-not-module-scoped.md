# SUP-10: govulncheck exceptions for go-jose v3 also silence the same advisories in go-jose v4, so SUP-02 can come back with CI green

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | CI vulnerability gate (`.github/scripts/govulncheck.sh`, `.github/govulncheck-exceptions`), `TestSecurity_SUP03_DependenciesAtLeastFixedVersions` |
| Location | `.github/govulncheck-exceptions:9-12`, `.github/scripts/govulncheck.sh:12-13`, `.github/scripts/govulncheck.sh:16-20`, `internal/securitytest/repo_security_sup_test.go:419-439` |
| Affects | release |
| Attacker | n/a (detection gap); a dependency change or bad merge that lowers go-jose v4, then any unauthenticated client of a `verify_jwt` route |
| CWE | CWE-1395 Dependency on Vulnerable Third-Party Component |
| Status | Open |

## Summary
SUP-03's fix allowlists GO-2026-6810 to GO-2026-6813 by OSV ID, to accept go-jose v3, which has no fixed release. Each of those IDs also covers go-jose v4 below 4.1.5 or 4.1.6, and GO-2026-6810 is SUP-02 itself. The script matches only the ID, so if go-jose v4 is lowered below 4.1.6, the unauthenticated `verify_jwt` CPU DoS comes back and both CI checks meant to catch it stay green.

## Details
- `.github/govulncheck-exceptions:9-12` lists bare IDs, with the comment "go-jose v3 via caddypki".
- vuln.go.dev lists three modules under each ID: `go-jose`, `go-jose/v3` (no fix), and `go-jose/v4` (GO-2026-6810 fixed in 4.1.6, the other three in 4.1.5).
- `govulncheck.sh:13` keeps only `.finding.osv` and drops `.finding.trace[0].module`. Line 16 reads only the ID column, and line 19 compares on the ID alone. A v4 finding with an allowed ID gets `allowed:` in the same way as the v3 finding.
- The second guard, `TestSecurity_SUP03_DependenciesAtLeastFixedVersions`, reads the `require` version from `go.mod` with a regex and ignores `replace` directives. If a `replace` points go-jose v4 at v4.1.5, `require` still says v4.1.9, but v4.1.5 is the version linked into the binary.
- Today, go-jose v4 is v4.1.9, so nothing is vulnerable now. This is a gap in the gate, not a live vulnerability.

## Reproduction
In a copy of the tree under the scratch directory:

```bash
go mod edit -replace github.com/go-jose/go-jose/v4=github.com/go-jose/go-jose/v4@v4.1.5
go build -o caddy ./cmd/caddy && go version -m caddy | grep -A1 go-jose/v4
#   dep github.com/go-jose/go-jose/v4 v4.1.9
#   =>  github.com/go-jose/go-jose/v4 v4.1.5
go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 -format json ./cmd/caddy/ | jq ...
#   GO-2026-6810 github.com/go-jose/go-jose/v4@v4.1.5 jwt.ParseSigned <- apigeecompat.(*VerifyJWT).ServeHTTP <- ...
bash .github/scripts/govulncheck.sh
#   allowed: GO-2026-6810 (go-jose v3 via caddypki; see above)
#   ... exit=0
go test ./internal/securitytest/ -run TestSecurity_SUP03 -v
#   --- PASS: TestSecurity_SUP03_DependenciesAtLeastFixedVersions
```

`TestSecurity_SUP10_GovulncheckExceptionDoesNotCoverOtherModules` (`internal/securitytest/security_sup2_test.go`) runs the real script with a stub `go` that emits one reachable go-jose v4 finding for GO-2026-6810. The script exits 0.

## Impact
If a regression lowers go-jose v4, nothing stops it from shipping. Then any internet client can spend tens of milliseconds of gateway CPU per request on every `verify_jwt` route (SUP-02), and the vulnerability gate reports success. The same applies to the CBC-HMAC and nested-JSON panics (GO-2026-6811 to 6813) for v4 below 4.1.5.

## Recommendation
- Make an exception a pair of OSV ID and module, for example `GO-2026-6810 github.com/go-jose/go-jose/v3 <reason>`. In the script, emit `"\(.finding.osv) \(.finding.trace[0].module)"` and match on both fields.
- Check SUP-03's minimums against the resolved versions, using `go list -m -json all` (which applies `replace`) or `go version -m` on the built binaries, not the `require` line.
- Regression test: `TestSecurity_SUP10_GovulncheckExceptionDoesNotCoverOtherModules`.
