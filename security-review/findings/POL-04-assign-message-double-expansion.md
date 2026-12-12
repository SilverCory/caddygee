# POL-04: `assign_message` expands `{flowvar.X}` values a second time, letting clients read arbitrary flow variables

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | assign_message |
| Location | `modules/apigeecompat/assign_message.go:125-142` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (where a proxy copies client data with `{flowvar.X}`) |
| CWE | CWE-1336 Improper Neutralization of Special Elements Used in a Template Engine |
| Status | Fixed on release (assign_message substitutes placeholders in one pass; substituted values are never re-expanded) |

## Summary
`resolveValue` first substitutes `{flowvar.X}`, then runs a second pass that substitutes bare `{name}` on the result. If a `{flowvar.X}` value came from the client (extracted header, path or query), the client can put `{some.secret.var}` in it and the second pass replaces it with that variable's value. In a response-phase assign_message, that value is returned to the client.

## Details
```go
if strings.Contains(s, "{flowvar.") {
    s = resolveFlowVars(s, fs)          // inserts client text
}
if strings.Contains(s, "{") {
    s = apigeeVarPattern.ReplaceAllStringFunc(s, ...)  // re-scans client text
}
```
Bare `{X}` templates are not affected because `ReplaceAllStringFunc` does not rescan its own output. Targets include KVM values, `calloutResponse.content`, `verifyapikey.*`, JWT claims, and `environment.name`. The same template path is used for request headers sent to the backend, so the client can also inject internal values into upstream headers.

## Reproduction
Overlay test `TestPOC_AssignDoubleExpansion`:
```
fs: private.backend_secret="s3cr3t", req.name="{private.backend_secret}" (client-supplied)
set_header X-Name "{flowvar.req.name}"           => "s3cr3t"
set_header X-Name "{req.name}"                   => "{private.backend_secret}"
phase response, set_body {"greeting":"hi {flowvar.req.name}"} => {"greeting":"hi s3cr3t"}
```

## Impact
Disclosure of any flow variable (KVM secrets, callout responses, credentials) to a client, on any proxy that echoes a client-controlled value using the `{flowvar.}` form.

## Recommendation
Do a single pass that handles both syntaxes, e.g. one regex `\{(?:flowvar\.)?([a-zA-Z][^}]*)\}`, so substituted values are never re-scanned. Regression test: a variable whose value is `{other}` must be emitted literally.
