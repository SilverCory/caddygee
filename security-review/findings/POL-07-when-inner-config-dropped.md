# POL-07: The `when` Caddyfile parser drops inner handler settings, so a conditional CORS policy becomes `Access-Control-Allow-Origin: *`

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | when (Caddyfile parsing of the inner handler) |
| Location | `modules/apigeecompat/conditional.go:398-727` (cors at 512-518, kvm 604-616, js_callout 617-638, default 716-726) |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (cross-origin web page) |
| CWE | CWE-942 Permissive Cross-domain Policy with Untrusted Domains |
| Status | Open |

## Summary
`parseConditionalCaddyfile` rebuilds each inner handler as hand-written JSON and keeps only the fields it knows. For `cors` it keeps none, so `cors` with no origins runs, and `CORS.ServeHTTP` treats an empty list as `*`. Other handlers lose fields silently too.

## Details
- `cors`: block drained, `{"handler":"cors"}` emitted. Origins, methods, headers and credentials are lost; `cors.go:62` then sets `Access-Control-Allow-Origin: *`.
- `kvm`: `map_name`, `collection`, `cache_ttl_seconds` dropped; only static entries remain, so live values are missing and conditions on them see `""`.
- `js_callout`: `lib_dir` dropped.
- `quota`: `limit_ref`, `interval_ref`, `collection` dropped.
- `raise_fault`, `verify_jwt`, `assign_message`, `verify_api_key`: any field added to the module later is dropped unless this switch is updated (PR #10 had to add `base_path` here by hand).
- `service_callout` and every other handler fall to `default` and lose all config; `service_callout` then fails Provision, so a conditional ServiceCallout makes the whole deploy fail.
- Only one inner directive is kept; a second directive in the same block overwrites `c.Inner`.

Apigee CORS policies are usually conditional (e.g. `request.header.origin != null`), so the transpiler emits exactly this shape.

## Reproduction
Bundle `scratchpad/review-POL/bundle/b/apiproxy` with PreFlow step `CORS-1` (AllowOrigins `https://app.example.com`, AllowCredentials true) under condition `request.header.origin != null`.
```
$ caddy adapt | jq '..|objects|select(.handler=="when")|.inner'
{"handler":"cors"}
$ curl -sD- -o/dev/null -H 'Origin: https://evil.example.net' http://127.0.0.1:28681/orders/v1/items | grep -i access-control
Access-Control-Allow-Origin: *
```

## Impact
Any origin can read responses cross-origin. Credentials are also dropped, so browsers will not attach cookies; impact is limited to APIs that rely on ambient credentials or network position. The general pattern can drop security-relevant settings in any handler.

## Recommendation
Parse the inner block by calling the inner directive's own registered parser (build a `httpcaddyfile.Helper` over the nested dispenser and call the `RegisterHandlerDirective` function), or have `when` accept a nested route of arbitrary handlers. Error on more than one inner directive. Make `cors` with no `allow_origins` fail Provision rather than default to `*`. Test: adapt a `when { cors { allow_origins https://a.example } }` and assert the origin list survives.
