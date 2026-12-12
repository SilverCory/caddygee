# SYS-04: Tenant identity stops at `/deploy`; routing, Firestore data, outbound identity and logs are all gateway-global

| Field | Detail |
|---|---|
| Severity | Informational (root cause; impact is rated in the linked findings) |
| Confidence | Confirmed (each consequence reproduced, see Reproduction) |
| Component | Whole system: deploy server, merger, apigeecompat modules, `consumers sync` |
| Location | `cmd/caddygee-server/main.go:251` (only place the project is used), `internal/transpiler/merger.go:32-52`, `modules/apigeecompat/{kvm,quota,verify_api_key,google_auth,service_callout}.go`, `internal/apikeys/sync.go` (#11) |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant with deploy rights, or with `consumers sync` rights (#11) |
| CWE | CWE-653 Improper Isolation or Compartmentalization |
| Status | Open |

## Summary
The project ID taken from the deploy token is used for exactly one thing: the GCS object name. Once the fragment is merged, nothing in the running gateway knows which tenant a route, policy, Firestore document, quota counter or outbound token belongs to. Every cross-tenant finding from the component reviews is a consequence of this. Fixing them one at a time, especially by allowlisting Caddy directives as a fix for SRV-01, leaves the rest open. Directive options such as `kvm collection`, `quota collection`, `service_callout audience` and `verify_api_key base_path` are cross-tenant capabilities on their own.

## Details
Where a tenant boundary is needed, and what the gateway uses instead:

| Resource | Keyed by today | Consequence (finding) |
|---|---|---|
| Route ownership | Fragment order `<project>__<service>`, then Caddy's directive order | Another tenant's paths and `/deploy` can be taken (SRV-02), fall-through and `/` catch-all (TRN-08) |
| Site block | Raw text concatenation | Fragment can close the block and capture all later tenants' routes under another host (SRV-01) |
| Named matchers | Base-path slug | First deployer squats a name and blocks the owner; racing deploys brick the bucket (SRV-06) |
| API products, apps, keys | Global IDs from folder and consumer names; product scope = path prefix | Keys valid on other tenants' proxies (AUTH-01, CLI-05); takeover and prune across pipelines (CLI-01, CLI-02) |
| KVM maps | Global `kvm/<map_name>`, collection from fragment | Read other tenants' KVM values and any Firestore document (POL-03) |
| Quota counters | `<identifier>_<window>` in one collection | One tenant's traffic exhausts another's quota (POL-11) |
| Outbound identity | One gateway service account, any audience, any URL | Tenant gets gateway-signed tokens for other tenants' backends (POL-02) |
| Admin surfaces | Loopback ports reachable from any route | Admin API, deploy server and metadata server exposed (SRV-01, SUP-01, SRV-05) |
| Logs | One stream, no tenant field | Every tenant's keys in one log (SYS-01); no attribution (SYS-03) |

## Reproduction
Each row was exercised end to end on a multi-tenant gateway built with a copy of `integration/harness_test.go` (scratch `review-SYS/itest/`):

- `sys_test.go`: a tenant route proxying to the admin port returned `/config/`, then `POST /x/admin/load` from the public listener replaced the config so another tenant's `/orders/abc` returned `owned`. `respond "{env.DEBUG_SIGNING_KEY}"` returned the secret.
- `fwd_test.go`: a fragment containing only a top-level `forward_auth` received another tenant's `/deploy` `Authorization` header and another tenant's consumer's `X-Api-Key`.
- `shadow_test.go`: a transpiled bundle at base path `/` received unrouted `/orders/admin` with the victim's credentials. A second tenant's transpiled `/orders` bundle under a different endpoint name captured `/orders/list` because `aaa-project` sorts first. The same endpoint name was rejected with `matcher is defined more than once`, and when deployed first, it blocked the owner's deploy.
- `race_test.go`: two instances sharing one bucket accepted conflicting fragments concurrently, and a fresh cold start then failed `caddy run`.
- `quota_test.go` (Firestore emulator): 6 requests to tenant A (limit 1000) made tenant B's first request (limit 5) return `429`.
- `kvm_test.go` (Firestore emulator): a tenant fragment read `kvm/payments-config` and `apps/payments_web-app` and forwarded the values to its own upstream.
- `gauth_test.go`: `service_callout` with an arbitrary `audience` sent the gateway's outbound token to the tenant's server.
- `pr11/internal/apikeys/sys_cross_test.go`: a second pipeline reusing a folder and consumer name replaced the secret's readers (same key) and widened the product to `/`; a third pipeline's `--prune` deleted both.

## Impact
No single additional exploit. The point is that "partly trusted tenant" isn't enforceable anywhere after `/deploy`, so a tenant can effectively do everything the gateway can.

## Recommendation
Make the project an explicit, server-enforced dimension instead of a storage prefix:

1. Don't merge tenant text. Have `/deploy` parse the fragment to JSON (`caddy adapt`), reject anything outside an allowlist of handler modules and options, and rebuild the route server-side. This removes block breakout, `import`, placeholders such as `{env.*}` and `{$VAR}`, and top-level middleware.
2. Give each project a path namespace it owns, recorded server-side, and wrap each tenant's routes in a `route` matched on that prefix, ending in a terminal `404`.
3. Have the server inject the tenant ID into every module that touches shared state: Firestore collection or document prefixes for KVM, quota, products and apps, and a `tenant` field that `verify_api_key` checks against the app's owner. Drop the `collection` options from the fragment surface.
4. Restrict outbound identity: an allowlist of audience and upstream pairs per project, or per-tenant service accounts.
5. Run `consumers sync` per project, with document IDs prefixed by project and prune limited to that prefix.
6. Add a project field to access logs and policy logs.

A single integration test with two tenants that asserts none of the rows above crosses between them would catch regressions.
