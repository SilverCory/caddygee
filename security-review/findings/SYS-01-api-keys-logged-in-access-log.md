# SYS-01: Access logs record every client's API key and debug token in plaintext

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | Merged Caddyfile server `log` directive, as used by `verify_api_key` and debug tokens |
| Location | `internal/transpiler/emitter_caddyfile.go:60-64` (server `log`), `internal/transpiler/emitter_caddyfile.go:38-42` (global `log`), `modules/apigeecompat/verify_api_key.go` `resolveKey`, `modules/apigeecompat/state.go` (`X-Apigee-Debug`, `_debug`) |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | anyone with read access to the gateway's logs (Cloud Logging viewers, log sinks, support tooling) |
| CWE | CWE-532 Insertion of Sensitive Information into Log File |
| Status | Fixed on release (Caddy's access log replaced by a fixed slog-schema record with no headers or query string) |

## Summary
The merged config turns on Caddy's access log for every request on the public listener. Caddy redacts only `Authorization`, `Cookie`, `Set-Cookie` and `Proxy-Authorization`, so the API key header that `verify_api_key` reads (`X-Api-Key` or similar), API keys sent as query parameters, and debug tokens (`X-Apigee-Debug` header or `?_debug=`) are all written to stdout in plaintext. Firestore deliberately stores only SHA-256 hashes of keys, and #11 keeps keys in Secret Manager "so keys never appear in logs", but the gateway logs every working key on first use.

## Details
`cloudRunServerDirectives` adds to the shared site block:

```caddyfile
log {
    output stdout
    format json
}
```

(`emitter_caddyfile.go:60-64`). Caddy's access logger serialises the full request URI and all request headers, except the four credential headers above. Nothing in the gateway adds `X-Api-Key`, `X-Apigee-Debug` or any query parameter to a redaction list. A tenant could add its own `log` filters in a fragment, but the site-level `log` is owned by the server and applies to every tenant.

Keys that reach the log:
- Header keys: `verify_api_key` with `api_key_ref request.header.<name>` (`verify_api_key.go`, `resolveKey`).
- Query keys: bundles that extract the key from `request.queryparam.apikey` with `ExtractVariables`. The whole `uri` is logged.
- Debug tokens: never expire (see POL-15), so a logged token is a permanent debug credential.

## Reproduction
Scratch integration test `review-SYS/itest/log_test.go` (harness copy). One proxy deployed, then:

```
GET /orders/list?apikey=QUERYKEY123
X-Api-Key: HEADERKEY456
Authorization: Bearer JWTSECRET
```

The Caddy access log line:

```json
{"logger":"http.log.access.log0","msg":"handled request","request":{..."uri":"/orders/list?apikey=QUERYKEY123","headers":{"Authorization":["REDACTED"],"X-Api-Key":["HEADERKEY456"],...}},"status":200}
```

## Impact
Anyone who can read the gateway project's logs, or any system those logs are exported to, collects every tenant's consumer API keys and every debug token in use. With Cloud Logging, `roles/logging.viewer` on the gateway project is usually granted far more widely than Secret Manager access. The keys stay valid until rotated, which defeats the Secret Manager-based design in #11.

## Recommendation
Redact credential-bearing headers and query parameters in the server's `log` block, for example:

```caddyfile
log {
    output stdout
    format filter {
        request>headers>X-Api-Key delete
        request>headers>X-Apigee-Debug delete
        request>uri query {
            delete apikey
            delete _debug
        }
        wrap json
    }
}
```

Better, derive the header list from every `api_key_ref` in the merged fragments so new header names are covered, and drop query-string debug tokens entirely. Regression test: an integration test that sends a key in a header and a query parameter and asserts neither value appears in the Caddy log stream.
