# TRN-21: Policy elements and fault-rule steps the gateway doesn't model are dropped without an error

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | bundle parser (`internal/apigee`), policy mapping |
| Location | `internal/apigee/types.go:23-30`, `:166-236`, `:328-331`; `internal/transpiler/mapper.go:732-759`, `:838-860` |
| Affects | release |
| Attacker | unauthenticated internet client (depends on the dropped element) |
| CWE | CWE-636 Not Failing Securely ('Failing Open') |
| Status | Open |

## Summary
The TRN-02 and TRN-07 fixes fail the transpile on unsupported policy types and inexpressible steps, and VerifyJWT keeps every unknown element so it can refuse it. The other supported policy types are decoded into structs that silently ignore whatever they don't model, and the ProxyEndpoint and TargetEndpoint structs have no fault-rule fields. A policy can therefore transpile and run while doing less than it says. This breaks the "A policy the gateway can't run fails the transpile" rule in `docs/security-standards.md`.

## Details
Dropped without error (examples, not exhaustive):

| Policy or element | Dropped content | Effect |
|---|---|---|
| AssignMessage | `<AssignVariable>` (parsed, never mapped), `<Copy>`, `<Set><Verb/Path/QueryParams/FormParams>`, `<Remove><QueryParams/Payload>`, `<Add><QueryParams>` | flags guarding later steps never set; forced verb or path not applied; credentials in query strings forwarded |
| AssignMessage | `<AssignTo createNew="true">var</AssignTo>` | headers meant for a new callout message (often a credential) are set on the live request and sent upstream; removals hit the live request |
| SpikeArrest | `<Identifier>`, `<MessageWeight>`, `<UseEffectiveCount>` | per-client limits become one bucket |
| RaiseFault | `<Set><Headers>`, `<Remove>`, `<Copy>` | e.g. `WWW-Authenticate` missing |
| ExtractVariables | `<Source>`, `<URIPath>`, `<QueryParam>`, `<FormParam>`, `<JSONPayload>` | see TRN-19 |
| Quota | `countRef`, `ref` forms, `type` | see TRN-20 |
| ProxyEndpoint / TargetEndpoint | `<FaultRules>`, `<DefaultFaultRule>`, `<PostClientFlow>` steps | error scrubbing and fault-path policies never run |

`types.go:23-30` has no fault-rule fields; `mapper.go:738-757` maps only Set/Add/Remove headers and Set payload.

## Reproduction
`TestSecurity_TRN21_AssignVariableGuardNotDropped`: PreFlow step `Flag` (AssignMessage `<AssignVariable><Name>blocked</Name><Value>true</Value>`) when `request.header.x-internal-token != "s3cret"`, then `Deny` when `blocked = "true"`. `GET /orders/x` without the token reaches the backend (200).

`TestSecurity_TRN21_UnmodelledPolicyContentFailsTranspile`: each policy in the table above, and an endpoint with `FaultRules` and `DefaultFaultRule` steps, transpiles without error.

## Impact
Guards built on AssignVariable never fire, verb or path pinning is lost, callout credentials leak to the proxied upstream, rate limits lose their per-client key, and fault rules that hide backend error details don't run. Each needs the bundle to use the element; none is reported.

## Recommendation
Decode every supported policy with a catch-all (`xml:",any"` and `xml:",any,attr"`) as VerifyJWT does, and fail the transpile on any element or attribute the mapping doesn't carry into the config. Parse `FaultRules`, `DefaultFaultRule` and `PostClientFlow`, and fail when they have steps until they are supported. Tests: the two tests above.
