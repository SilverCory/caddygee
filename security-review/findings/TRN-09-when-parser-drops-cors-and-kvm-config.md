# TRN-09: `when` re-parses inner policies with its own parser and drops CORS and KVM config, so a conditional CORS step allows any origin

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `when` Caddyfile parser |
| Location | `modules/apigeecompat/conditional.go:512-518`, `:604-616`, `:716-726`; `modules/apigeecompat/cors.go` `ServeHTTP` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (cross-origin web page) |
| CWE | CWE-942 Permissive Cross-domain Policy with Untrusted Domains |
| Status | Open |

## Summary
`parseConditionalCaddyfile` doesn't call each module's own Caddyfile parser. It has its own partial copy per directive. For `cors`, it drains the block and emits `{"handler":"cors"}`. With an empty `AllowOrigins`, the CORS module sends `Access-Control-Allow-Origin: *` and answers every `OPTIONS` with 204. For `kvm`, it keeps only `entry` lines and drops `map_name`, `collection` and `cache_ttl_seconds`, so Firestore values are never used. Unknown inner directives (for example `service_callout` or a future module) get `{"handler":"<name>"}` with no config.

## Details
- `conditional.go:512-518`: `case "cors": for h.NextBlock(1) { ... } c.Inner = json.RawMessage(`{"handler":"cors"}`)`.
- `cors.go`: `if len(c.AllowOrigins) == 0 ... { allowOrigin = "*" }`, and `if r.Method == http.MethodOptions { w.WriteHeader(204); return nil }`.
- `conditional.go:604-616`: kvm keeps only `entries`.
- Apigee bundles usually put CORS behind a condition (`request.verb = "OPTIONS"` or `request.header.origin != null`), so this path is the common one.

## Reproduction
c16 (base `/orders`): PreFlow `Cors` (AllowOrigins `https://app.example.com`, AllowCredentials true) with `<Condition>request.header.origin != null</Condition>`, and `Kvm` (`mapIdentifier="orders-config"`) with a condition. The emitted Caddyfile carries the full config inside `when`. After adapt:
```text
{"handler":"cors"}
{"entries":{"backend":"x"},"handler":"kvm"}
$ curl -D- -H 'Origin: https://evil.example.net' localhost:28480/orders/x
Access-Control-Allow-Origin: *
```

## Impact
A conditional CORS policy that restricts origins becomes `*`. Credentials aren't allowed, which limits it to responses that don't depend on cookies. Keys supplied by browser JavaScript still work cross-origin. Conditional KVM lookups silently ignore Firestore, so runtime config changes, for example rotating a backend URL or a value used for authorization, have no effect.

## Recommendation
Unmarshal the inner block with the real module's parser. Wrap the inner tokens in a new `httpcaddyfile.Helper` and call the registered directive's setup function, or have each module implement `caddyfile.Unmarshaler` properly (they're all stubs returning nil) and use `caddyfile.UnmarshalModule`. Fail on unknown inner directives. Test: `when` around `cors { allow_origins https://a }` provisions with `AllowOrigins == ["https://a"]`.
