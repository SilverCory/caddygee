# TRN-04: MatchesPath globs are copied verbatim into Caddy `path`, where `/**` matches one segment and a trailing `/*` matches many

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | condition translation (`apigeeGlobToCaddy`) |
| Location | `internal/condition/matcher.go:569-573` (used at `:356`, `:362`, `:431-433`, `:455`, `:565`) |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (MatchesPath globs become anchored RE2 path_regexp with Apigee segment semantics) |

## Summary
`apigeeGlobToCaddy` returns its input unchanged, on the assumption that Caddy's `path` matcher uses `*` and `**` like Apigee. It doesn't. In Caddy v2.11.7, a pattern with two `*` that doesn't start with `*` falls through to `path.Match`, where each `*` stops at `/`. A flow on `MatchesPath "/admin/**"` therefore matches `/admin/x` but not `/admin/x/y`. Deeper requests skip that flow and its auth policies, and go to the next flow or the PostFlow fallback. In the other direction, a single trailing `*` is a prefix match in Caddy, so `MatchesPath "/items/*"` (one segment in Apigee) matches `/items/1/secret` too.

## Details
- `matcher.go:571-573`: `func apigeeGlobToCaddy(pattern string) string { return pattern }`.
- Caddy `modules/caddyhttp/matchers.go:495-529` (v2.11.7): a single `*` at the start or end gives a suffix or prefix match. A pattern starting and ending with `*` gives a substring match. Anything else goes to `path.Match`.
- Apigee: `*` is exactly one path segment and `**` is any number of segments.
- The `when` runtime matcher (`conditional.go:297-332`) implements Apigee's semantics. The same pattern therefore behaves differently as a flow condition and as a step condition.

## Reproduction
Base `/orders`. `Deny` is a RaiseFault 401 standing in for auth. Run in the custom Caddy with `scratchpad/review-TRN/run.sh`.

c14: flow `admin` on `proxy.pathsuffix MatchesPath "/admin/**"` with Deny, plus a PostFlow request step (AssignMessage), so a fallback route exists.
```text
/orders/admin/x               -> denied-by-auth [401]
/orders/admin/x/y             -> backend saw GET /admin/x/y [200]
/orders/admin/users/42/delete -> backend saw GET /admin/users/42/delete [200]
```
c6: flow `item` on `MatchesPath "/items/*"` (no auth), then `rest` on `/**` with Deny.
```text
/orders/items/1         -> 200 (correct)
/orders/items/1/secret  -> 200 via the unauthenticated item flow (Apigee: no match for item)
```
Without a PostFlow, deep `/admin/**` requests match no flow and fall out of the proxy's route into whatever top-level route comes next (see TRN-08).

## Impact
Any flow that protects a subtree with `/**` (the usual Apigee idiom) only protects the first level. Requests two or more levels deep reach the backend without that flow's authentication, through the PostFlow fallback or another tenant's route. Trailing single `*` flows over-match and steal deeper paths from later flows.

## Recommendation
Translate explicitly, not by copying:
- A trailing `/**` becomes `path <prefix> <prefix>/*`, which is Caddy's prefix match.
- A trailing single `*` becomes `path_regexp ^<escaped prefix>/[^/]+$`.
- `**` mid-pattern becomes `path_regexp` with `(/[^/]+)*`.
- Anything else with wildcards becomes an anchored `path_regexp` built segment by segment.

Share one glob implementation, and one test table, between the static translator and `when`. Tests: `/admin/**` must match `/admin/a/b/c`, and `/items/*` must not match `/items/1/2`, both in emitted matchers and in `evalCondition`.
