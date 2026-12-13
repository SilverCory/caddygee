# TRN-18: ProxyEndpoints with nested base paths are routed in file-name order, so `/orders` can take `/orders/admin` traffic

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | transpiler endpoint routes (`mapProxyEndpointRoutes`) |
| Location | `internal/transpiler/mapper.go:187-195`, `:262`; `internal/apigee/parser.go:203-216`; Caddy `caddyconfig/httpcaddyfile/directives.go:499-517` (v2.11.9) |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Open |

## Summary
Each ProxyEndpoint becomes one `route @endpoint` block matching `path <base> <base>/*`, emitted in the order the endpoint files are read (alphabetical). Caddy only re-sorts same-directive routes by path length when the matcher has exactly one path, so these blocks keep file order. When one bundle has endpoints at `/orders` and `/orders/admin` and the `/orders` file sorts first, every `/orders/admin/...` request is handled by the `/orders` endpoint, without the admin endpoint's PreFlow, flows or target. Apigee picks the most specific base path.

## Details
- `parser.go:203-216`: endpoints are appended in `os.ReadDir` order.
- `mapper.go:189-195`: routes are emitted in that order; `:262` gives each endpoint two paths.
- Caddy `sortRoutes`: "we can only confidently compare path lengths if both directives have a single path to match", so two-path matchers aren't sorted.
- The deploy server wraps the fragment in one `handle` block, which doesn't change the order inside it.

## Reproduction
`TestSecurity_TRN18_NestedBasePathRoutesToMostSpecificEndpoint`: `proxies/default.xml` at `/orders` (no auth) and `proxies/zz-admin.xml` at `/orders/admin` with a `Deny` PreFlow, served inside a `handle` block as the deploy server does:
```text
GET /orders/admin        -> 200 "be saw GET /admin"
GET /orders/admin/users  -> 200 "be saw GET /admin/users"
```
Renaming the admin file to `aa-admin.xml` gives 401 for both.

## Impact
An internet client reaches the nested endpoint's backend paths through the broader endpoint, skipping the nested endpoint's authentication. Precondition: one bundle with nested base paths whose broader endpoint file sorts first.

## Recommendation
Sort endpoint routes by base path length, longest first, before emitting, or give each endpoint route a single-path matcher plus an exclusion of more specific sibling base paths. Test: the case above with both file orders must deny. The same ordering question applies to one project's fragments across `handle` blocks (see report notes for SRV).
