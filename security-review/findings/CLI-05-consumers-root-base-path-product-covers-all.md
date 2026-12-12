# CLI-05: A proxy at base path `/` gets a product whose keys are accepted by every proxy on the gateway

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers sync, verify_api_key product matching |
| Location | `internal/apikeys/config.go:173-178`, `modules/apigeecompat/verify_api_key.go:326-337` (#10) |
| Affects | #10, #11 |
| Attacker | Consumer holding a key for a root-path proxy; bundle author who controls the bundle in the consumers `--dir` |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (products match the proxy base path exactly; empty and / base paths match nothing; project_wide covers a product's own project; admin API, consumers sync and migrate refuse or report root base paths) |

## Summary
`basePaths` maps an empty or missing `<BasePath>` to `/`. `productCovers` trims the trailing slash, gets `""`, and treats that as covering every path. So a consumer of any proxy deployed at `/` (supported since the bare-base-path fix) holds a key that `verify_api_key` accepts on every other proxy, defeating the per-proxy scoping that K-2's fix and `docs/api-keys.md` ("a key only works on its own proxy") promise.

## Details
```go
bp := strings.TrimSpace(ep.HTTPProxyConnection.BasePath)   // config.go:174
if bp == "" { bp = "/" }
```
```go
bp = strings.TrimSuffix(bp, "/")                            // verify_api_key.go:331
if bp == "" || path == bp || strings.HasPrefix(path, bp+"/") { return true }
```
The same prefix rule also makes a product for `/orders` cover a separate proxy at `/orders/admin`.

## Reproduction
- `TestPoC_RootBasePathProduct` (scratch worktree, `internal/apikeys`): a bundle without `<BasePath>` loads with `base paths [/]`.
- `TestPoC_RootProductCoversAll` (scratch worktree, `modules/apigeecompat`): `productCovers([/], "/payments")`, `"/admin/x"` and `"/orders"` all return `true`.

## Impact
A key issued for the root proxy unlocks every `verify_api_key`-protected proxy on the gateway, including other tenants'. Precondition: some consumers file sits beside a bundle with no base path or `/`, or a nested-path layout as above.

## Recommendation
Bind products to proxies rather than path prefixes (store the proxy/fragment identity on the product and on the `verify_api_key` config, compare exactly), or at least compare the policy's `BasePath` to the product's base paths by equality instead of prefix. Until then, have `consumers validate`/`sync` refuse a `/` base path. Regression tests: a product with `["/"]` must not cover a policy with `BasePath: "/payments"`; a product with `["/orders"]` must not cover `"/orders/admin"`.
