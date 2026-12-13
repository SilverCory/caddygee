# SRV-22: Fragments for a base path starting with /caddygee-owner are refused

| Field | Detail |
|---|---|
| Severity | Informational |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server fragment policy |
| Location | `cmd/caddygee-server/fragment_policy.go:95-97`, `ownership.go:21` |
| Affects | release |
| Attacker | none (a tenant's own deploy fails) |
| CWE | CWE-1286 Improper Validation of Syntactic Correctness of Input |
| Status | Open |

## Summary
The transpiler names matchers from the base path slug, so `/caddygee-owner-api` gives `@caddygee_owner_api_get`. The policy refuses any matcher name starting with the reserved `caddygee_owner_`, so that proxy can never be deployed. Nothing crosses a tenant boundary.

## Details
`checkFragmentSource` compares `strings.ToLower(text)` with `"@"+ownerMatcherPrefix`. Server-made matchers are only ever `caddygee_owner_<n>`, and every fragment is now inside its own handle block, where its matcher names can't collide with them anyway.

## Reproduction
`TestSecurity_SRV22_BasePathNamedLikeReservedMatcherDeploys`, with `CADDYGEE_SECURITY_RUN_OPEN=1`:
```
a fragment for base path /caddygee-owner-api was refused: 400 fragment not allowed: line 1: matcher names starting with caddygee_owner_ are reserved
```

## Impact
Self-inflicted denial of deploys for one unusual base path.

## Recommendation
Give the server's matchers a name the transpiler can't produce (for example a prefix with a character a slug never contains, such as `caddygee__owner`), or have the transpiler refuse the base path with a clear error.
