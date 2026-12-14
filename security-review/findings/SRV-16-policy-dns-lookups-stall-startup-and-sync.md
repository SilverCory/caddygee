# SRV-16: DNS lookups in the fragment policy let one tenant stall every instance's startup and sync

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced with an unresponsive DNS server) |
| Component | caddygee-server fragment policy, cold start, sync |
| Location | `cmd/caddygee-server/fragment_policy.go:456-467`, `sync.go:61-99`, `main.go:653-681`, `entrypoint.sh:17-26` |
| Affects | release |
| Attacker | tenant with deploy rights |
| CWE | CWE-400 Uncontrolled Resource Consumption |
| Status | Fixed on release (fragment policy no longer resolves DNS; addresses are checked when Caddy connects; cold start checks fragments concurrently and starts Caddy without tenant routes after COLD_START_TIMEOUT, sync no longer holds the deploy mutex while checking, and fragments are limited in size, routes and upstreams) |

## Summary
This is a new way to do what SRV-10 described. `upstreamPolicy.check` resolves each upstream hostname with a 3-second timeout, one after another, and accepts the upstream when the lookup fails. A tenant can store a fragment with many hostnames under a name server that never answers. Every instance that hasn't checked the fragment before spends 3 s per hostname: new instances in cold start, which `entrypoint.sh` aborts after 30 s, and running instances in `syncOnce`, which holds `s.mu` and so blocks `/deploy` there.

## Details
- `check` (`fragment_policy.go:456`) runs `LookupIPAddr` with `context.WithTimeout(..., 3*time.Second)` per upstream, `service_callout` URL and `jwks_uri`. The lookups are sequential and not shared between instances. A lookup error returns nil (SRV-11), so the fragment is stored.
- The policy cache is per process. Each new instance runs `buildAndWriteCaddyfile` → `planFragments` → `checkFragment` for every stored fragment before writing the Caddyfile. `entrypoint.sh` exits 1 if the file doesn't appear within 30 s, so the container never starts.
- Running instances evaluate the fragment in `syncOnce` with `s.mu` held (`sync.go:62`), and `handleDeploy` waits on `s.mu` with no timeout.
- A 1 MiB fragment can hold thousands of upstreams, so hours of lookups.

## Reproduction
`TestSecurity_SRV16_PolicyCheckTimeIsBounded` points the process resolver at a UDP socket that never replies and checks a fragment with 4 upstream hostnames:
```
checking one fragment with 4 upstream hostnames took 12s against an unresponsive DNS server
```
10 hostnames reach entrypoint.sh's 30 s limit.

## Impact
After one deploy, no new instance can start: scale-out, instance recycling and new revisions all fail, and capacity shrinks to zero as Cloud Run recycles instances. Deploys for every tenant hang on running instances while they sync. Recovery needs an operator to find and delete the object in the bucket.

## Recommendation
Don't resolve DNS at policy-check time. Accept only hostnames, and enforce addresses at dial time (see SRV-11). If a lookup is kept, give the whole fragment one small time budget, resolve unique hosts concurrently, reject on error or timeout, and cap the number of upstreams per fragment. Start Caddy without waiting on fragment checks (serve the last good config, then reload), and don't hold `s.mu` while checking fragments.
