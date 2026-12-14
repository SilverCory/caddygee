# SRV-05: API key and debug-token admin endpoints accept any Google identity and are not scoped to a tenant

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Likely (read in code, not run) |
| Component | caddygee-server `/developers`, `/apps`, `/products`, `/debug-token` |
| Location | `cmd/caddygee-server/apikeys.go:40-48`, `cmd/caddygee-server/main.go:413-444`, `cmd/caddygee-server/main.go:152`, `Dockerfile:58` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | anyone with a Google account who can reach port 9090 (directly, or through a tenant fragment, see SRV-01) |
| CWE | CWE-862 Missing Authorization |
| Status | Fixed on security/fixes (admin allowlist failing closed; records scoped to the caller's project; deploy server on 127.0.0.1 and 9090 no longer exposed) |

## Summary
The API key admin API and debug-token endpoints authenticate with `verifyDebugCaller`, which accepts any valid Google ID token for the audience and ignores `CADDYGEE_ALLOWED_CALLERS`. There is no notion of an owning tenant, so any caller can mint API keys for any product, rewrite any product's `base_paths` and quota, and revoke any app. The server listens on all interfaces and the image exposes the port.

## Details
`requireAuth` (`apikeys.go:40-48`) calls `verifyDebugCaller` (`main.go:413-444`). That function only checks `email` and `sub` are present and, when set, that `email == DEBUG_ALLOWED_EMAIL`. It does not call `callerAllowed`, does not require a service account, and accepts user accounts. With `DEBUG_ALLOWED_EMAIL` unset (the default), every Google identity with a token for the gateway audience is an admin. Setting `DEBUG_ALLOWED_EMAIL` limits the API to one identity and also limits debug tokens to that identity, so operators cannot give API key management to tenants safely either way.

Once authenticated:

| Endpoint | What any caller can do |
|---|---|
| `POST /apps` | Create an approved key bound to any `product_ids`, returned in the response (`apikeys.go:219-267`) |
| `POST /products` | `Set` (overwrite) any product whose name slugs to an existing ID, replacing its `base_paths`, quota and owner (`apikeys.go:427-438`) |
| `PUT`/`DELETE /products/{id}` | Widen or delete any product |
| `POST /apps/{id}/revoke` | Disable any tenant's app |
| `POST /developers` | Overwrite any developer record (ID is derived from the email, `apikeys.go:89-98`) |
| `POST /debug-token`, `/debug-token/revoke` | Mint debug tokens, or revoke anyone's |

Reachability: Caddy proxies only `/deploy` to port 9090 (`emitter_caddyfile.go:68-70`), and Cloud Run only routes `$PORT`, so on a default Cloud Run deployment these endpoints are not reachable from the internet. However, the server binds `":"+port` on all interfaces (`main.go:152`), the image `EXPOSE`s 9090 (`Dockerfile:58`), the README tells operators to call `POST https://<deploy-server>/debug-token`, and any tenant can proxy to it with `reverse_proxy localhost:9090` (confirmed in SRV-01: `GET /pwn-srv/health` returned 200 through the public listener).

## Reproduction
Not run against Firestore. Reachability through a tenant fragment was confirmed in SRV-01's PoC. The authorization logic was read in code: `verifyDebugCaller` has no allowlist or tenant check on any path.

## Impact
Where port 9090 is reachable, any outsider with a GCP account can issue themselves a working API key for any product and bypass `verify_api_key` on every tenant's proxies, change other tenants' product paths and quotas, or revoke their keys.

## Recommendation
- Authorise admin calls against an explicit admin allowlist that fails closed, separate from `DEBUG_ALLOWED_EMAIL`.
- Record an owning project on products and apps, and only let a caller create keys for, or modify, products owned by its own project. Use `Create` instead of `Set` for new products and developers so existing records are not overwritten.
- Bind the deploy server to `127.0.0.1` and drop `EXPOSE 9090`, or route the admin API through Caddy explicitly if it is meant to be public.

Regression test: a unit test with a fake verifier asserting that a caller outside the admin list gets 401 on each endpoint, and that a caller from project A cannot create an app for a product owned by project B.
