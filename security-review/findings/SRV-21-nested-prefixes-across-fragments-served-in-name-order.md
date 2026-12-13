# SRV-21: A project's fragments with nested prefixes are served in object-name order, so the more specific one can be skipped

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server path ownership wrapper |
| Location | `cmd/caddygee-server/ownership.go:232-265`, `internal/transpiler/merger.go:20-50` |
| Affects | release |
| Attacker | unauthenticated internet client, against a tenant with nested fragments |
| CWE | CWE-863 Incorrect Authorization |
| Status | Open |

## Summary
Ownership lets one project's fragments overlap (`pathOwner.conflicts` only compares different projects). Each fragment becomes a `handle` with a named matcher holding several path patterns, and Caddy keeps such handles in file order, which is object-name order. When `my-project/a-orders` routes `/orders/*` and `my-project/b-orders-admin` routes `/orders/admin/*` with extra checks, every `/orders/admin/...` request goes to the first handle. Handle blocks are mutually exclusive, so the admin fragment and its checks never run.

## Details
Caddy sorts `handle` directives by path specificity only for a single inline path matcher. The gateway's `/deploy` and `/health` handles are sorted first for that reason, and the tenant handles keep their order. `servedFragments` sorts names alphabetically (`ownership.go:240`). Which fragment wins depends on service names, not on which prefix is more specific. TRN-18 is the same problem within one bundle.

## Reproduction
`TestSecurity_SRV21_MoreSpecificFragmentHandlesItsPaths` deploys the two fragments above and finds the first route in the loaded config that matches `/orders/admin/users`. With `CADDYGEE_SECURITY_RUN_OPEN=1`:
```
GET /orders/admin/users is handled by the /orders fragment, not the /orders/admin fragment and the checks it applies:
{"group":"group7","handle":[{"handler":"subroute","routes":[{"handle":[{"caddygee_project":"my-project",...{"body":"public-orders...
```

## Impact
Authentication, API key, quota or other policies in the more specific proxy are skipped for its whole subtree, and the less specific proxy's upstream gets those requests.

## Recommendation
Order the wrapped handles by the length of their longest claim, most specific first, or reject overlapping claims within one project as well as across projects. Keep this test.
