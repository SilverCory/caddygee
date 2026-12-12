# AUTH-01: API keys are not bound to a tenant, so a product with empty or `/` base paths unlocks every proxy on the gateway

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | `verify_api_key` (request time), with the product writers: caddygee-server `/products`, `/apps`, and `caddygee-cli consumers sync` (#11) |
| Location | `modules/apigeecompat/verify_api_key.go:301-320` (master/working tree); `verify_api_key.go:326-336` `productCovers` on #10; `cmd/caddygee-server/apikeys.go:397-434`, `:191-246`; `internal/apikeys/config.go` `basePaths` and `internal/apikeys/sync.go` `syncProduct` on #11 |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Anyone who can write one product, app and key into the shared Firestore database: a tenant running `consumers sync`, or any caller the `/products` and `/apps` admin API accepts |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on security/fixes (apps and products bound to a project; a `/` product still covers its own project's routes, see CLI-05) |

## Summary
`verify_api_key` decides whether a key is valid for a proxy only by checking whether one of the key's products has a `base_paths` entry that covers the path. Keys, apps and products carry no tenant or project, and all tenants share one Firestore database. A product with no `base_paths`, or with `/`, covers every proxy on the gateway. Anyone who can create such a product can then mint a key that passes every tenant's `VerifyAPIKey`.

## Details
The only authorization check is the base-path test:

```go
// verify_api_key.go:310 (master)
if len(prod.BasePaths) == 0 {
    return prod, id, nil
}
```

```go
// verify_api_key.go:327-332 (#10)
if len(basePaths) == 0 {
    return true
}
...
if bp == "" || path == bp || strings.HasPrefix(path, bp+"/") {   // "/" trims to ""
```

Nothing ties a product, app or key to the tenant that owns the proxy:
- `api_keys/{sha256}` holds `app_id` and `enabled`. `apps/{id}` holds `status` and `product_ids`. `api_products/{id}` holds `base_paths` and quota. There is no project field, and `verify_api_key` has no setting that says which tenant's products it accepts.
- `firestore_app` points at one database (`FIRESTORE_PROJECT_ID`), so every tenant's keys must live there for the gateway to see them. The #11 `--project` flag is documented as "Project holding caddygee's Firestore database" (`cmd/caddygee/consumers.go:104`).

Ways a product that covers everything gets created:
- **Admin API** (`apikeys.go:397`): `POST /products` stores `base_paths` exactly as sent, including `[]` or `["/"]`. `POST /apps` (`apikeys.go:191`) creates an app that is already `approved` (`:246`), links it to any `product_ids`, including another tenant's product, and returns a key. Both endpoints only require `verifyDebugCaller`, which accepts any Google identity with the right audience when `DEBUG_ALLOWED_EMAIL` is unset (`cmd/caddygee-server/main.go:440`).
- **#11 `consumers sync`**: `basePaths()` turns a bundle with an empty `<BasePath>` into `"/"`. PR #4 made bare base paths supported, so any tenant with such a proxy gets a product, and keys, valid on every proxy on the gateway. A tenant can also write directly to the shared database, because `sync` needs `roles/datastore.user` on that project.

## Reproduction
Firestore emulator on port 8693. Caddy was built from the working tree with PR #10 applied (the base-path design doesn't change this result). The seed program is in `scratchpad/review-AUTH/merged/cmd/seed/main.go`. It writes:
- product `payments`, `base_paths: ["/payments"]`, with key `payments-key`
- product `rootprod`, `base_paths: ["/"]`, with key `root-key`
- product `anyprod`, no `base_paths`, with key `any-key`

The proxy under test is the transpiled `testdata/integration/verify_api_key` bundle (base path `/test/verify-api-key`). None of the products names that base path.

```text
root-key  /test/verify-api-key/x => upstream saw /x [200]
any-key   /test/verify-api-key/x => upstream saw /x [200]
none      /test/verify-api-key/x => {"fault":{"faultstring":"Invalid or disabled API key",...}} [401]
```

## Impact
`VerifyAPIKey` stops isolating tenants. A key issued for one tenant's product works on every other tenant's proxy, either because the product covers everything or because an app can link to another tenant's product. The attacker gets unauthenticated-equivalent access to every API that relies only on a key. Combined with the admin API accepting any Google identity when `DEBUG_ALLOWED_EMAIL` is unset (SRV-05), that attacker can be anyone on the internet with a Google account.

Related findings: SRV-05 (admin API), CLI-02 (folder name collision) and CLI-05 (the `/` product #11 creates) are the ways such products and apps get written. This finding is about the request-time check: because it has no tenant binding, each of those write paths becomes a bypass on every tenant's proxy.

## Recommendation
- Record the owning tenant (project ID) on products, apps and keys. Have the transpiler emit the tenant's project ID into `verify_api_key` (the deploy server already knows it from the caller's token), and reject any product whose project doesn't match.
- Treat empty `base_paths` as covering nothing, not everything. Reject `/` or empty base paths at write time (admin API and #11 `sync`), unless an operator explicitly marks the product as gateway-wide.
- Scope `/products` and `/apps` to the caller's project. An app may link only to products of the same project.
- Regression test: a key whose product is `[]`, `["/"]` or another tenant's base path gets 401 on a proxy owned by a different tenant.
