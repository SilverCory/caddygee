# TRN-24: `--skip-policy` lets Python `Script`, `Ldap`, `ExternalCallout`, `GraphQL` and other check policies be dropped

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (gateway behaviour reproduced; Apigee element names from its policy reference, not run) |
| Component | `--skip-policy` (`neverSkipTypes`) |
| Location | `internal/transpiler/policies.go:13-57`, `:90-101` |
| Affects | release |
| Attacker | bundle author or pipeline operator using `--skip-policy` |
| CWE | CWE-636 Not Failing Securely ('Failing Open') |
| Status | Open |

## Summary
`--skip-policy` refuses policy types listed in `neverSkipTypes`, keyed by the XML root element. Two keys use display names rather than element names: the Python policy's element is `<Script>` (listed as `PythonScript`) and the LDAP policy's is `<Ldap>` (listed as `LDAP`). Several types that can deny a request aren't listed: `ExternalCallout` (gRPC callout, like the listed `JavaCallout`), `GraphQL` (query validation and depth limits), `AssertCondition` and `MonetizationLimitsCheck`. Each can be dropped with one flag, contrary to the TRN-02 fix's promise that security types can't be skipped.

## Details
- `policies.go:16-57`: the deny-list.
- `policies.go:95-96`: the check is `neverSkipTypes[pol.Type]`, with `pol.Type` the root element name (`parser.go:91`).
- An allow-list fails safer: unknown future types would be refused by default.

## Reproduction
`TestSecurity_TRN24_SkipPolicyRefusesSecurityTypes`: a bundle whose PreFlow runs policy `P` of each type above transpiles with `SkipPolicies: ["P"]` and the step is dropped.

## Impact
A pipeline that adds `--skip-policy` to get a bundle through drops a check that can reject requests, and the policy's protection is lost without the error that the flag's design promises. Needs someone to pass the flag.

## Recommendation
Invert the list: only allow skipping a named set of types known to have no request-blocking effect (logging, statistics, caching, message transforms), and refuse everything else. Test: the test above.
