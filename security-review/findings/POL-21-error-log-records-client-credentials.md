# POL-21: Caddy's error log still records every client credential, and the access log `error` field records resolved callout URLs

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | gateway logging: Caddy's `http.log.error` logger, `access_log` |
| Location | `internal/transpiler/emitter_caddyfile.go:43-47` (global `log`), `modules/apigeecompat/access_log.go:212-214`, `modules/apigeecompat/service_callout.go:147-150` |
| Affects | release |
| Attacker | anyone with read access to the gateway's logs; an internet client can make the requests that get logged |
| CWE | CWE-532 Insertion of Sensitive Information into Log File |
| Status | Open |

## Summary
This is an incomplete fix of SYS-01. The `access_log` module replaced Caddy's access log, but the global `log { output stdout format json }` block still enables Caddy's error logger. Whenever a handler returns an error, Caddy logs the whole request: the full URI with its query string and every header except `Authorization`, `Cookie`, `Set-Cookie` and `Proxy-Authorization`. API keys in `X-Api-Key` or `?apikey=` and debug tokens reach the log again. Separately, the new `access_log` writes `err.Error()` into its `error` field, and a `service_callout` error contains the resolved target URL, including flow variables such as KVM secrets.

## Details
- `caddyhttp/server.go` (Caddy v2.11.9) builds `errLog` with `zap.Object("request", LoggableHTTPRequest{...})`. `LoggableHTTPRequest` writes `uri` (`r.RequestURI`) and `headers`. Errors with status 500 or more are logged at `ERROR`, the rest at `DEBUG`.
- `cloudRunGlobalBlock` sets the default logger to stdout at `CADDY_LOG_LEVEL` (default `INFO`), so the `http.log.error` entries are written.
- Handlers that return an error include `reverse_proxy` (upstream down or timing out, 502/504), `service_callout`, `js_callout` script errors and `google_auth` token failures. Firestore errors in auth modules surface the same way.
- `access_log.go:212-214`: `entry.Error = err.Error()`. `service_callout.go:148` wraps the `*url.Error` from `client.Do`, whose text is `Get "<resolved URL>": ...`. Callout URLs built from `{flowvar.X}` often carry a backend key from a KVM.

## Reproduction
Caddy built from `./cmd/caddy`, global options as emitted by `cloudRunGlobalBlock`, one route proxying to a closed port:
```text
$ curl -H 'x-api-key: SECRETKEY123' -H 'X-Apigee-Debug: DEBUGTOKEN' 'http://127.0.0.1:18713/orders/x?apikey=QUERYSECRET'
{"level":"error","logger":"http.log.error","msg":"dial tcp 127.0.0.1:1: connect: connection refused",
 "request":{..."uri":"/orders/x?apikey=QUERYSECRET","headers":{..."X-Api-Key":["SECRETKEY123"],"X-Apigee-Debug":["DEBUGTOKEN"]}},"status":502,...}
```
Tests:
- `TestSecurity_POL21_ErrorLogHasNoClientCredentials` (`integration/security_pol2_test.go`) deploys a fragment whose upstream is closed and watches the Caddy log for the header key, query key and debug token.
- `TestSecurity_POL21_AccessLogErrorHasNoCalloutSecrets` (`modules/apigeecompat/security_pol2_test.go`) shows `"error":"service_callout: executing request: Get \"http://127.0.0.1:1/v1/lookup?key=kvm-secret-value\": ..."`.

## Impact
During any upstream outage, or for any request a client can make fail, the API keys and debug tokens of the affected clients are written to Cloud Logging in plaintext, as in SYS-01. Callout failures write backend secrets held in KVMs. Anyone who can read the logs can reuse them.

## Recommendation
- Turn off Caddy's request logging in the error logger: set the default log to exclude `http.log.error`, or add a `log` block whose `format filter` deletes `request>headers` and `request>uri` from `http.log.error`. Log errors through `access_log`'s fixed schema instead.
- In `access_log`, record a fixed error class (for example the handler name and status) instead of `err.Error()`. In `service_callout`, wrap errors without the URL (log the configured `target_url` template, not the resolved one).
- Keep both tests above as regression checks.

## Related
[SYS-08](SYS-08-error-log-records-request-credentials.md) found the same error-log leak independently; its integration test covers the upstream-outage case.
