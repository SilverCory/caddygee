# SRV-12: Glob characters in a path matcher take another tenant's paths past the ownership check

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server path ownership |
| Location | `cmd/caddygee-server/ownership.go:38-70`, `fragment_policy.go:322-336` |
| Affects | release |
| Attacker | tenant with deploy rights |
| CWE | CWE-706 Use of Incorrectly-Resolved Name or Reference |
| Status | Fixed on release (top-level path matchers must be fixed prefixes of ASCII letters, digits and `._~-`, so glob, escape and non-ASCII patterns are refused in fragments and CADDYGEE_PATH_OWNERS) |

## Summary
This bypasses the SRV-02 fix. Ownership compares path patterns as literal prefixes, but Caddy's path matcher treats a pattern without `*` as a `path.Match` glob, where `?` and `[...]` match characters. A tenant claiming `/[o]rders/v1/login` or `/order?` doesn't overlap `/orders` by the claim rules, yet its handle block matches `/orders/v1/login` or `/orders`. When its object name sorts first, it serves those requests in place of the owner.

## Details
`claimOf` (`ownership.go:38`) rejects `*` inside a prefix and `checkRoutePath` rejects `{}`. Nothing rejects `?`, `[`, `]` or `\`. `pathClaim.overlaps` uses string prefixes, so `/[o]rders/v1/login` and `/orders` don't conflict. `wrapFragment` puts the pattern into the handle's matcher unchanged (`ownership.go:263`). Caddy's `MatchPath` ends with `path.Match(pattern, reqPath)` for patterns that aren't a prefix/suffix/substring form, which is where the glob applies.

Handle blocks with named matchers keep the order in the merged file, which is sorted by `project__service` (`merger.go`). The gateway's own `/deploy` and `/health` handles use inline path matchers and are sorted first, so they can't be taken this way.

## Reproduction
Real Caddy on the merged Caddyfile from `handleDeploy`:
```
deploy zz-victim/orders -> 200   route /orders/* { respond victim }
deploy aa-evil/login    -> 200   route /[o]rders/v1/login { respond attacker-login }
GET /orders/x         -> 200 "victim"
GET /orders/v1/login  -> 200 "attacker-login"
```
`TestSecurity_SRV12_GlobPathCannotClaimAnotherTenantsPath` and the fuzz target `FuzzSecurity_SRV2_ClaimCoversCaddyPathMatch` (seeds `/[o]rders`, `/order?`, `/x\y`) fail with `CADDYGEE_SECURITY_RUN_OPEN=1`.

## Impact
A tenant whose project ID sorts before the victim's can take any exact path, or a whole subtree via `/[o]rders/v1/login` plus its `/*` form. It receives the victim's users' credentials and API keys and answers in the victim's name. `CADDYGEE_PATH_OWNERS` doesn't help, as it uses the same comparison.

## Recommendation
Reject any path pattern containing `?`, `[`, `]` or `\`, in fragments and in `CADDYGEE_PATH_OWNERS`. Better, have the wrapper match only claims the server builds from a validated prefix (`[A-Za-z0-9._~/-]`), so the handle's matcher and the claim can't mean different things. Keep the fuzz target, which compares claims against Caddy's own `MatchPath`.
