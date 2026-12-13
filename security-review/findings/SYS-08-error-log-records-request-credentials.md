# SYS-08: Caddy's error log still records every request header and the query string, so API keys and debug tokens are logged whenever a request ends in a 5xx

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | Merged Caddyfile global `log`, Caddy `http.log.error`, `access_log` (SYS-01 fix) |
| Location | `internal/transpiler/emitter_caddyfile.go:43-47` (global `log`), Caddy v2.11.9 `modules/caddyhttp/server.go:655-659,780-790` |
| Affects | release |
| Attacker | Anyone with read access to the gateway's logs; any client or upstream outage can trigger the logging |
| CWE | CWE-532 Insertion of Sensitive Information into Log File |
| Status | Duplicate of POL-21 (kept for its integration test) |

## Summary
SYS-01's fix replaced Caddy's access log with the fixed-schema `access_log` module, but Caddy's server also writes an `http.log.error` entry for every handler error, and for status 500 and above it logs at ERROR level with the full request: every header except `Authorization`, `Cookie`, `Set-Cookie` and `Proxy-Authorization`, plus the raw URI with its query string. The global `log` block sends that logger to stdout at INFO. A failed upstream, an unreachable `service_callout` target, or a `google_auth` token error therefore writes every client's `X-Api-Key`, `?apikey=`, `X-Apigee-Debug` and `?_debug=` value to the log. This bypasses SYS-01.

## Details
`server.go:655` builds `LoggableHTTPRequest{Request: r.Clone(...), ShouldLogCredentials: false}` for every request and attaches it to the error logger. When the handler chain returns an error and the server has no error routes, `server.go:780-790` logs it at ERROR for status >= 500. `LoggableHTTPRequest.MarshalLogObject` writes `uri` (`r.RequestURI`, query included) and all headers through `LoggableHTTPHeader`, which only redacts the four credential headers above. `reverse_proxy` returns a 502 `HandlerError` on a dial failure, so any upstream outage triggers it.

## Reproduction
`TestSecurity_SYS08_ErrorLogRedactsCredentials` (`integration/security_sys2_test.go`) deploys a route to a closed port and sends `GET /orders/list?apikey=QRYKEY…` with `X-Api-Key` and `X-Apigee-Debug`. The gateway answers 502 and Caddy writes:

```
{"level":"error","logger":"http.log.error","msg":"dial tcp 127.0.0.1:39069: connect: connection refused","request":{...,"uri":"/orders/list?apikey=QRYKEY…","headers":{"X-Api-Key":["HDRKEY…"],"X-Apigee-Debug":["…"]...
```

## Impact
During any upstream outage every client key that reaches the failing route is written in plaintext to Cloud Logging, the exposure SYS-01 was fixed to remove. Debug tokens never expire (POL-15), so a logged one stays usable.

## Recommendation
Stop Caddy logging the request in error entries: in the global options, configure `log` with `exclude http.log.error` and log handler errors from `access_log` instead (it already records `Error`), or add a `log` filter for `http.log.error` that deletes `request>headers` and `request>uri`. Extend the SYS-01 test, as `TestSecurity_SYS08_ErrorLogRedactsCredentials` does, to cover 5xx responses.

## Related
Duplicate of [POL-21](POL-21-error-log-records-client-credentials.md), found independently. POL-21 also covers callout URLs in the access log's `error` field.
