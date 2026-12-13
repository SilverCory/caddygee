# POL-10: Quota passes every request through when the Firestore transaction fails, and concurrent requests make it fail

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced against the Firestore emulator) |
| Component | quota |
| Location | `modules/apigeecompat/quota.go:155-161`, `188-230` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (or any holder of one API key) |
| CWE | CWE-636 Not Failing Securely ('Failing Open') |
| Status | Fixed on release (an atomic increment replaces the transaction, the check is detached from client cancellation, and a failed check returns 503) |

## Summary
Every request runs a read-modify-write Firestore transaction on a single counter document. When the transaction errors, `ServeHTTP` logs and calls `next`. Concurrent requests for the same identifier contend on that one document, transactions abort, and those requests skip the quota. An attacker who sends requests in parallel bypasses the quota, which is the case the quota exists for.

## Details
```go
exceeded, err = q.checkFirestore(r.Context(), id, limit, interval)
if err != nil {
    q.logger.Error("quota: Firestore check failed, falling back to pass-through", ...)
    return next.ServeHTTP(w, r)
}
```
Other errors take the same path: Firestore outage, quota/permission errors, the client cancelling the request (the transaction uses `r.Context()`), and `DataTo` failures reset the counter to 1 (`quota.go:214-220`). `window_end` is written but never read, and documents are never deleted (unbounded growth unless a TTL policy is configured outside the code).

## Reproduction
Overlay test `TestPOC3_QuotaContention` against `gcloud emulators firestore` (container `fs-POL`, port 8694): `allow 10`, 300 concurrent requests with the same identifier.
```
contention: allow=10, 300 concurrent requests, passed=300
```
The emulator's locking differs from production Firestore, so the exact pass rate will differ, but production Firestore also aborts contended transactions (one document sustains roughly one write per second), and every abort passes the request.

## Impact
Quotas protecting backends or metering paid tiers can be exceeded by parallelism alone. Load on the counter document also adds latency to every request on the proxy.

## Recommendation
Fail closed (429 or 503) on error, optionally configurable per policy. Replace the transaction with `firestore.Increment` on sharded counters (or a local token pre-allocation per instance with periodic sync) so contention does not cause errors. Use a context not tied to client cancellation. Test: with the emulator, N concurrent requests over the limit must pass at most `allow`, and an injected Firestore error must return 429/503.
