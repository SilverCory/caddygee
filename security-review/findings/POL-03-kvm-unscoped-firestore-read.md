# POL-03: KVM `map_name` and `collection` are unscoped, so a proxy can read any tenant's KVM or any Firestore document

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Likely (read in code, not run against Firestore) |
| Component | kvm |
| Location | `modules/apigeecompat/kvm.go:65-86`, `kvm.go:124-143`, `kvm.go:165-169`; `internal/transpiler/mapper.go:826-830` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant with deploy rights; also accidental collision between tenants |
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key |
| Status | Fixed on security/fixes (maps stored per project; collection not settable; gateway flow variables protected) |

## Summary
Live KVM reads `Collection(k.Collection).Doc(k.MapName)` with the gateway's shared Firestore client. Both values come from the fragment unchanged, with no tenant prefix. Two tenants whose bundles use the same `mapIdentifier` (e.g. `config` or `secrets`) read the same document, and a malicious tenant can name any other tenant's map, or any other collection (`apps`, `api_products`, `debug_blocklist`), and load every string field into its own flow state.

## Details
```go
// kvm.go:129
snap, err := k.fsClient.Collection(k.Collection).Doc(k.MapName).Get(ctx)
...
for k, v := range raw { if s, ok := v.(string); ok { result[k] = s } }
```
- The transpiler sets `MapName` straight from the Apigee `mapIdentifier` (`mapper.go:829`); Apigee scopes KVMs per environment/organization/proxy, which is lost here.
- `collection` is accepted by the Caddyfile parser (`kvm.go:165-169`) with no restriction.
- Every field of the document becomes a flow variable under its own name, not just the keys the policy `Get`s, so a document can also overwrite unrelated flow variables (`environment.name`, `verifyapikey.*`).
- The value is then readable through `assign_message` (`set_body {secretField}` in the response phase) or `js_callout`.
- The cache key is `MapName` only, per handler instance, so there is no cross-handler cache poisoning, but there is also no isolation.

## Reproduction
Not run against the emulator. Fragment a tenant could deploy:
```
route /my-project/leak {
    flow_state
    kvm { map_name other-team-secrets }
    assign_message { phase response
        set_body "{dbPassword} {apiToken}" }
    respond 200
}
```
or `kvm { collection apps  map_name <app-id> }` to read an app's `name`/`developer_id`.

## Impact
Cross-tenant read of KVM values, which in Apigee commonly hold backend credentials and API tokens. Also reads non-KVM collections the gateway SA can access. Survives an SRV-01 directive allowlist, since `kvm` would be an allowed handler.

## Recommendation
Prefix the document ID with the tenant's project namespace at deploy time (the deploy server knows it), e.g. `kvm/<project>__<map>`, and reject `collection` (or pin it to `kvm`) in tenant fragments. Copy only the keys named by the policy's `Get`/`AssignTo` into flow state. Test: two fragments from different projects with the same `map_name` resolve to different documents; a fragment with `collection apps` is rejected.
