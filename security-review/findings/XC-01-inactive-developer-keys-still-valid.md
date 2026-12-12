# XC-01: Deactivating a developer doesn't revoke its apps' keys

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server developer API and `verify_api_key` |
| Location | `cmd/caddygee-server/apikeys.go:158-170`, `modules/apigeecompat/verify_api_key.go` (no developer lookup) |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | Holder of a key belonging to a developer an operator has deactivated |
| CWE | CWE-613 Insufficient Session Expiration; CWE-863 Incorrect Authorization |
| Status | Fixed on release (verify_api_key rejects keys whose developer document in the app's project is not active) |

## Summary
`DELETE /developers/<id>` only sets `developers/<id>.status` to `inactive`. `verify_api_key` reads `api_keys`, `apps` and `api_products`, but never the developer. Every key belonging to that developer's apps keeps working. In Apigee, deactivating a developer revokes access for all their apps.

## Details
- `cmd/caddygee-server/apikeys.go:158-170`: the `DELETE` handler updates `status` to `inactive` and returns 204.
- `modules/apigeecompat/verify_api_key.go`: the resolution chain is `api_keys/<hash>` → `apps/<app_id>` (status must be `approved`) → `api_products/<id>`. `developer_id` is only copied into a flow variable.

## Reproduction
`TestSecurity_XC01_InactiveDeveloperKeysRejected` (`integration/security_sys_test.go`, needs the Firestore emulator) creates a product, developer, app and key through the server's admin API, calls `DELETE /developers/<id>` (developer status becomes `inactive`), then calls a proxy with the key for the first time, so no cache is involved:

```
key of a deactivated developer got 200, want 401: deactivating a developer must revoke its apps' keys
```

## Impact
An operator who deactivates a developer to cut off access, for example after a leaked key or offboarding, believes access is revoked when it isn't.

## Recommendation
Either look up `developers/<developer_id>` in `verify_api_key` (cached like apps) and reject when it isn't `active`, or have the developer `DELETE` handler also revoke the developer's apps. Add an integration test that deactivates a developer and expects 401.
