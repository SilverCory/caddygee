# TRN-08: Requests a proxy doesn't route fall through to other tenants' routes, and a `/` base path becomes a gateway-wide catch-all

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | flow mapping (PreFlow scoping fix), fragment merge |
| Location | `internal/transpiler/mapper.go:191-205`, `:230-244`; `internal/transpiler/merger.go:32-52` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client; tenant with an ordinary bundle whose base path is `/` or empty |
| CWE | CWE-668 Exposure of Resource to Wrong Sphere |
| Status | Fixed on security/fixes (endpoint routes end in a 404; fragments wrapped per owner) |

## Summary
A proxy's endpoint route ends in a subroute of its flows. When no flow matches and there is no fallback (no PostFlow request steps, and at least one flow), the subroute returns without writing a response. Caddy then continues to the next top-level route in the shared site block, after the proxy's PreFlow has already run. A bundle with BasePath `/` or empty gets an endpoint route with no matcher. Caddy sorts it last, so it receives every such fall-through request, with the original path and all of the caller's credentials. Apigee would return a 404 from the proxy that owns the base path.

## Details
- `mapper.go:191`: `base := strings.TrimSuffix(..., "/")` turns `/` into `""`. `:199-205` then leaves `endpoint.Matcher` nil, and the endpoint emits as a bare `route {`.
- `mapper.go:242`: a fallback is added only `if len(ep.PostFlow.Request.Steps) > 0 || (len(ep.Flows) == 0 && ...)`. Otherwise unmatched requests leave the subroute.
- The comment at `mapper.go:230-233` assumes leaving the subroute means "not exposed". In a merged multi-tenant config it means "handled by whoever is next".
- TRN-04 (deep `/**` paths) and TRN-03 (dropped OR branches) both increase the number of requests that fall through.
- Unrelated to tenant intent: SRV-02 covers a malicious tenant deliberately claiming another tenant's base path.

## Reproduction
Scratch: `scratchpad/review-TRN/mt4/`. The victim (base `/payments`) has flows `list` (`request.verb = "GET"`) and `admin` (`/admin/**` + Deny) and no PostFlow. A second tenant's bundle has `<BasePath>/</BasePath>` and no flows. Both were transpiled with `--fragment` and merged with `caddygee-cli merge`, and each backend echoes its name.
```text
POST /payments/charge -> tenant-C backend saw /payments/charge key=victim-key [200]
GET  /payments/charge -> tenant-A backend saw /charge [200]
```
With only the `/` tenant deployed alongside others (`mt/`): `GET /anything` and `GET /deploy/x` also go to that tenant's backend.

## Impact
Requests meant for one tenant, including their `x-api-key`, `Authorization` and cookies, are delivered to another tenant's backend whenever the first tenant's flows don't match. A `/` base path, valid in Apigee and supported since PR #4, is enough. The receiving tenant needs no malicious config. The victim's PreFlow (for example a quota or an AssignMessage that adds an internal header) has also run on that request.

## Recommendation
- End every endpoint route with a terminal handler: run PostFlow and the target as Apigee does, or `respond 404` with Apigee's error body. Never fall out of the endpoint route.
- Reject `/` and empty base paths in fragments for a shared gateway, or allow them only for an operator-designated project.
- Test: merge a victim with only conditional flows and a `/` tenant, and assert that an unmatched victim request returns 404 and never reaches the other backend.
