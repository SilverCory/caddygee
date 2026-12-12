# AUTH-06: JWKS refresh blocks every request under one lock, has no stale fallback, and doesn't check status or size

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | `verify_jwt` JWKS fetch |
| Location | `modules/apigeecompat/verify_jwt.go:200-254`, `:89` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | None directly; triggered by a slow or failing identity provider, or by a bundle author's `jwks_uri` |
| CWE | CWE-400 Uncontrolled Resource Consumption |
| Status | Open |

## Summary
When the JWKS is missing or older than 5 minutes, the first request takes the write lock and fetches the JWKS while holding it. Every other request on that policy waits behind it. On failure, nothing is cached, so each waiting request refetches in turn (10 s timeout each). The old key set is never served while stale. The response status isn't checked, the body size isn't limited, `http://` URIs are allowed, and an unknown `kid` doesn't trigger a refresh.

## Details
- `verify_jwt.go:207-222`: `v.jwksMu.Lock(); defer v.jwksMu.Unlock()`, then `v.jwksClient.Get(v.JWKSURI)` while the lock is held.
- On error, `return nil, fmt.Errorf(...)` leaves `jwksKeys` and `jwksFetched` unchanged, so the next request tries again.
- `json.NewDecoder(resp.Body).Decode` has no `io.LimitReader` and no `resp.StatusCode` check.
- `jwks_uri` comes from the bundle, so the gateway makes a GET request to any URL the bundle author chooses. This is a blind SSRF, and it would need cross-checking with the SSRF area.

## Reproduction
`scratchpad/review-AUTH/wt/modules/apigeecompat/zz_auth_jwt_poc_test.go` `TestPOCJWKSFailure`. The JWKS server takes 300 ms and returns 500:

```text
10 concurrent requests while JWKS endpoint fails: 10 upstream fetches, 3.012s total (serialised under write lock)
```

With a hanging endpoint, each request waits 10 s times its position in the queue.

## Impact
If the identity provider is slow or down, the gateway hangs or rejects all JWT-protected requests for that policy, and goroutines pile up. Because the body isn't limited, a hostile or compromised `jwks_uri` can exhaust memory in the process all tenants share. A routine key rotation, where a new `kid` appears before the 5-minute expiry, causes 401s until the next refresh.

## Recommendation
- Fetch outside the request lock, using single-flight. Serve the last good key set while a refresh is in progress or failing. Add back-off on failure.
- Check `resp.StatusCode == 200`, wrap the body in `io.LimitReader` (for example 1 MiB), and require `https://`.
- Refresh once, rate-limited, on an unknown `kid`. Ignore keys whose `use` isn't `sig` or whose `alg` doesn't match.
- Regression test: with a failing JWKS endpoint after a successful fetch, requests still verify with the cached keys and only one fetch is in flight at a time.
