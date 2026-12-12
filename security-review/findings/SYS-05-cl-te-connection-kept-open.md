# SYS-05: Requests with both Content-Length and Transfer-Encoding keep the connection open, so trailing bytes run as a second request

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | Caddy listener (Go `net/http` server) behind the Cloud Run front end |
| Location | Merged config listener (`internal/transpiler/merger.go:32`), Go `net/http` request parsing |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client, only if a front end in the path frames the request by Content-Length |
| CWE | CWE-444 Inconsistent Interpretation of HTTP Requests ('HTTP Request Smuggling') |
| Status | Open |

## Summary
When a request carries both `Content-Length` and `Transfer-Encoding: chunked`, Caddy frames the body by chunked encoding and keeps the connection open. Any bytes after the chunked terminator are then parsed and served as a new request. RFC 9112 section 6.3 says a server that gets such a message must close the connection after responding. A front end that frames by `Content-Length` would forward those bytes as part of one request's body, and Caddy would run them as a request the front end never saw: a classic CL.TE desync.

## Details
The gateway relies on Google's front end (load balancer, then Cloud Run) to normalise HTTP framing. Caddy itself accepts the ambiguous message. The smuggled request goes through Caddy's normal routing, so it gets the same policies as any request. The risk is to whatever the front end enforces or attributes per request: Cloud Armor rules, IAP, per-request logging, and response queue poisoning of other users when the front end reuses upstream connections.

The TE.CL direction (chunked first, short Content-Length) was not desynced. Caddy reads the whole chunked body.

## Reproduction
`TestSecurity_SYS04_MultiTenantClientAttacks/without_Firestore/CL.TE_with_smuggled_request` in `integration/security_sys_test.go` sends:

```
GET /orders/list HTTP/1.1
Host: gateway.example.com
Content-Length: 66
Transfer-Encoding: chunked

0

GET /payments/status HTTP/1.1
Host: gateway.example.com

```

The test reads the first response and keeps the connection open for a second. Tenant B's upstream received `/status` on 3 of 3 runs, so Caddy kept the connection and served the trailing bytes as a second request. (A client that closes straight after the first response races the server and sometimes doesn't see it, which is why an earlier version of the test was flaky.)

```
request reached tenant B's upstream as "/status"; allowed: [A] (status 200)
```

Whether Google's front end passes such a request through wasn't tested; it can't be reached from this environment.

## Impact
No impact while the only path to Caddy is a front end that rejects or normalises CL+TE, as Google's front end is expected to. It matters if caddygee is put behind another proxy (a self-managed load balancer, a sidecar, an on-premises deployment) or exposed directly. Then a client could smuggle requests past front-end controls and poison responses for other clients.

## Recommendation
Reject requests that carry both headers with `400` and close the connection. Caddy has no built-in option, so the fix is a small listener wrapper or handler in the custom build that checks `r.TransferEncoding` and the raw `Content-Length` header and sets `Connection: close`. Alternatively, document that caddygee must only be exposed behind a front end that normalises framing. The table row above is the regression test.
