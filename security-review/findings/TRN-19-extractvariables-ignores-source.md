# TRN-19: ExtractVariables reads the client's request whatever `<Source>` or `<Variable name>` the policy names

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | ExtractVariables mapping, `extract_vars` |
| Location | `internal/apigee/types.go:354-378`; `internal/transpiler/mapper.go:926-943`; `modules/apigeecompat/extract_variables.go:59-100` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-807 Reliance on Untrusted Inputs in a Security Decision |
| Status | Fixed on release (`<Source>` other than request/message, unmodelled sources and unreadable `<Variable name>` fail the transpile; `<Variable name>` reads that variable via `variable_pattern`) |

## Summary
The parser keeps only `<VariablePrefix>`, `<IgnoreUnresolvedVariables>`, `<Header>` and top-level `<Variable>`. `<Source>` is dropped, so a policy that extracts from a ServiceCallout response (`<Source>calloutResponse</Source>`) reads the client's request headers instead. `<Variable name="...">` names the variable to extract from, but the name is ignored (`_ = v.Name`) and the pattern runs on the request path. Values the bundle treats as coming from a trusted service or a verified token are therefore chosen by the client, and checks on them pass.

## Details
- `types.go:355-360`: no `Source`, `URIPath`, `QueryParam`, `FormParam` or `JSONPayload` field.
- `mapper.go:932-941`: header patterns are keyed by header name only; `Variable` patterns become `path_patterns` and `v.Name` is discarded.
- `extract_variables.go:66-100`: headers are read from `r.Header`, path patterns from `r.URL.Path`.
- `<URIPath>`, `<QueryParam>`, `<FormParam>` and `<JSONPayload>` are dropped with no error (see TRN-21).

## Reproduction
`TestSecurity_TRN19_ExtractVariablesDoesNotReadClientForOtherSources`, PreFlow `EV` then `Deny` when the check fails:
```text
EV: <Source>calloutResponse</Source>, Header X-Auth-Result -> auth.ok; Deny when auth.ok != "yes"
  GET /orders/x                         -> 401
  GET /orders/x  X-Auth-Result: yes     -> 200 (client forged the callout result)
EV: <Variable name="jwt.VJ.decoded.claim.sub"><Pattern>/orders/{sub}</Pattern>; Deny when u.sub != "admin"
  GET /orders/admin                     -> 200 (sub taken from the path)
```

## Impact
Token introspection or authorisation callouts whose result is read with ExtractVariables (a common Apigee pattern) become client-controlled: the client sends the header the callout would have returned and passes the check, or sets identity values forwarded to the backend. Precondition: the bundle uses `<Source>` other than `request`, or `<Variable name>`.

## Recommendation
Model `<Source>` and every extraction element, or fail the transpile when the policy has a `<Source>` other than `request` (or `message` in a request flow), a `<Variable>`, or any element the module can't run. Test: the two bundles above must either be refused or deny the forged request.
