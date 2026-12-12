# POL-13: Callout responses, response-phase bodies and in-memory quota buckets have no size bounds

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | service_callout, assign_message, quota |
| Location | `modules/apigeecompat/service_callout.go:148`, `assign_message.go:77-82` and `145-173`, `quota.go:234-249` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client; callout or upstream backend |
| CWE | CWE-770 Allocation of Resources Without Limits or Throttling |
| Status | Open |

## Summary
Three places grow memory with no limit. Each request can hold a full copy of a backend response, and the in-memory quota map grows by one entry per distinct identifier forever.

## Details
- `service_callout.go:148`: `io.ReadAll(resp.Body)` with no `LimitReader`, then the body is copied into a flow variable string.
- `assign_message` response phase buffers the entire upstream response in a `bytes.Buffer` before writing it (`assign_message.go:77-82`). A client that requests a large download on a route with a response-phase AssignMessage makes the gateway hold it in memory; streaming, `Flush` and WebSocket upgrades also stop working. The upstream `Content-Length` header is kept even when `set_body` changes the body.
- `quota.go:239-243`: `q.buckets[id]` entries are never evicted. Used only when Firestore is not configured; with a client-controlled identifier, each new value adds an entry.

## Reproduction
Not run.

## Impact
Memory exhaustion on the shared instance under large responses or many identifiers; truncated or broken responses when `set_body` changes the length.

## Recommendation
Wrap callout bodies in `io.LimitReader` (e.g. 1 MiB, configurable) and fail when exceeded. In response-phase AssignMessage, buffer only when a body mutation is configured, cap the buffer, and delete `Content-Length` when rewriting the body. Evict expired quota buckets (sweep on insert or use an LRU). Tests: a callout returning 10 MiB fails; a 10 MiB upstream through header-only AssignMessage streams.
