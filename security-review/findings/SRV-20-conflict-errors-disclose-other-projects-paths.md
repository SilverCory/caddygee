# SRV-20: /deploy conflict errors name other projects' path claims

| Field | Detail |
|---|---|
| Severity | Informational |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server /deploy |
| Location | `cmd/caddygee-server/ownership.go:204-230`, `main.go:359-362` |
| Affects | release |
| Attacker | tenant with deploy rights |
| CWE | CWE-209 Generation of Error Message Containing Sensitive Information |
| Status | Open |

## Summary
When a fragment overlaps another project's claim, `/deploy` returns 409 with the other claim's exact prefix ("path /orders* overlaps /orders-internal-admin, which another project already routes"). Deploying broad wildcards such as `/a*` lets a tenant list every other tenant's prefixes, including unpublished admin or internal paths.

## Details
`ownershipConflict` formats `o.claim` into the reason, and `handleDeploy` returns it to the caller as a policy error.

## Reproduction
`TestSecurity_SRV20_ConflictErrorHidesOtherProjectsPaths`, with `CADDYGEE_SECURITY_RUN_OPEN=1`:
```
/deploy's conflict error names another project's path: 409 fragment not allowed: path /orders* overlaps /orders-internal-admin, which another project already routes
```

## Impact
Discovery of other tenants' routes, which helps target them. No access is gained by itself.

## Recommendation
Return only the caller's own conflicting path ("path /orders* overlaps a path another project routes"), and log the other claim server-side for the operator.
