# SYS-09: A stored fragment the fragment policy now rejects gives up its paths and ID token audiences, so another project can take them

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server `planFragments`, fragment policy, `mergeLoadable` |
| Location | `cmd/caddygee-server/ownership.go:183-200` |
| Affects | release |
| Attacker | Tenant with deploy rights, after an upgrade or a transient check failure |
| CWE | CWE-693 Protection Mechanism Failure; CWE-639 Authorization Bypass Through User-Controlled Key |
| Status | Open |

## Summary
`planFragments` considers stored fragments oldest first and records each served fragment's paths and audiences as taken. A fragment `checkFragment` rejects is skipped before that (`ownership.go:186`), so its claims are free. `mergeLoadable` keeps the claims of a fragment Caddy can't load "so another project can't take them while it's broken", but a fragment the policy rejects gets no such protection. Every release that tightens the policy (AUTH-11's `forward_token`, SRV-11's upstream fixes, SRV-13's expression fixes) drops fragments that were valid when deployed and hands their paths and audiences to the first project that asks.

## Details
- `ownership.go:184-188`: `claims, err := s.checkFragment(f.content); if err != nil { plan.rejected[f.name] = err.Error(); continue }`. The `taken` list is only appended after the ownership check.
- The same happens on one instance when `checkFragment` fails transiently, since `adaptJSON` failures are cached as policy rejections (SRV-17), and when the upstream DNS check resolves differently on one instance.
- Once another project's fragment is stored, the owner's fixed redeploy keeps its old age in the plan and wins, then GCS resets its creation time and the instances hand the path back to the attacker on their next sync (SRV-15).

## Reproduction
`TestSecurity_SYS09_PolicyRejectedFragmentKeepsItsClaims` (`integration/security_sys2_test.go`) stores `tenant-a/orders.caddyfile`, a fragment the previous release accepted (`verify_google_idtoken … forward_token`) that routes `/orders` and uses `google_auth https://orders-backend.invalid`, then starts the gateway. Cold start logs `not serving stored fragment tenant-a/orders.caddyfile: … forward_token is not allowed`. Then `aaa-evil` deploys:

- a route for `/orders`: 200, and `GET /orders/list` from tenant A's clients reaches the attacker's upstream with their headers
- a `google_auth` route for `https://orders-backend.invalid`: 200

## Impact
After an upgrade, a tenant can take another tenant's base paths, receive its clients' traffic and credentials, and take its backend's ID token audience (getting the gateway's identity for that backend). The owner's deploys then fail with 409. `caddygee-server check` reports `DROPPED` but nothing stops deploys before the owner fixes the fragment.

## Recommendation
Treat every stored fragment's claims as taken, whatever its policy or load result: compute claims from the adapted JSON even when the policy rejects it (or record each fragment's claims when it is accepted, for example in object metadata), and only release them when the object is deleted. Keep `TestSecurity_SYS09_PolicyRejectedFragmentKeepsItsClaims` and add a unit test that `planFragments` keeps a policy-rejected fragment's paths in `taken`.
