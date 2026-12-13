# POL-28: `client.ip` is the left-most `X-Forwarded-For` value, which the client chooses

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) with `TRUSTED_PROXIES` covering the peer; Likely for production, depending on the address Cloud Run's front end connects from |
| Component | when (`client.ip`), Cloud Run global options |
| Location | `modules/apigeecompat/condition_eval.go:599-606`; `internal/transpiler/emitter_caddyfile.go:38-42` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-348 Use of Less Trusted Source |
| Status | Open |

## Summary
The POL-06 fix made `client.ip` available in conditions, read from Caddy's `client_ip` variable. The emitted global options set `trusted_proxies static <ranges>` without `trusted_proxies_strict`. In that mode Caddy takes the first (left-most) address in `X-Forwarded-For` whenever the peer is a trusted proxy. Load balancers append the real client address to whatever the client sent, so the left-most value is the client's own choice, and IP allowlists written as `client.ip` conditions can be bypassed.

## Details
- Caddy `server.go` `trustedRealClientIP` returns the first value of the client IP headers unless `TrustedProxiesStrict > 0`.
- `TRUSTED_PROXIES` defaults to the GCP load balancer ranges; operators set it so `client.ip` reflects real clients, which is exactly when it becomes spoofable.
- `access_log` records the same spoofable `client_ip`.

## Reproduction
Caddy with `trusted_proxies static 127.0.0.1/32` and `when "not (client.ip = \"203.0.113.7\")" { raise_fault 403 }`:
```text
curl /svc/x                                                 -> 403
curl -H 'X-Forwarded-For: 203.0.113.7, 198.51.100.9' /svc/x -> 200 (client_ip 203.0.113.7)
```
`TestSecurity_POL28_ClientIPNotTakenFromClientXFF` (`integration/security_pol2_test.go`) runs this through the real gateway with `TRUSTED_PROXIES=127.0.0.1/32`.

## Impact
IP allowlists and per-IP quotas based on `client.ip` can be bypassed or evaded by setting `X-Forwarded-For`. Requires the deployment's trusted proxies to cover the address requests arrive from.

## Recommendation
Emit `trusted_proxies_strict` in the `servers` block, so Caddy walks `X-Forwarded-For` from the right and stops at the first untrusted address. Document that `client.ip` is only meaningful when `TRUSTED_PROXIES` matches the front end. Keep the integration test above.
