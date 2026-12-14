# SRV-06: Fragments are only validated against one instance's view of the bucket, and cold start does not validate, so one bad fragment can block every deploy and crash new instances

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Likely (read in code, not run); matcher collision confirmed |
| Component | caddygee-server /deploy, sync, cold start |
| Location | `cmd/caddygee-server/main.go:268-321`, `cmd/caddygee-server/main.go:543-569`, `cmd/caddygee-server/sync.go:61-112`, `entrypoint.sh:29` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant with deploy rights; anyone with write access to the config bucket |
| CWE | CWE-367 Time-of-check Time-of-use (TOCTOU) Race Condition |
| Status | Fixed on release (deploys take a lock object in the bucket; cold start, sync, check and /deploy leave out stored fragments Caddy can't load; named matchers are scoped by the ownership handle blocks) |

## Summary
`s.mu` serialises deploys within one instance only. Two deploys handled by different Cloud Run instances each validate against a bucket that does not yet contain the other's fragment, and both are written. If the two fragments conflict (for example the same named matcher), the merged config is invalid. From then on every deploy from every tenant fails Gate 2, running instances stop syncing, and new instances crash at startup because cold start writes the merged Caddyfile without validating it.

## Details
- The deploy flow reads the bucket, validates, reloads, then writes its own object (`main.go:283-314`). Nothing such as a GCS generation precondition or a lock object ties the write to the bucket state that was validated.
- Fragments share one site block, so named matchers are global across tenants. `caddy adapt` rejects `matcher is defined more than once: @m`.
- `buildAndWriteCaddyfile` (`main.go:543-569`) merges and writes to disk with no `validateCaddyfile`. `entrypoint.sh:29` then `exec`s `caddy run`, which exits on an invalid config, so the container fails its start.
- `syncOnce` (`sync.go:82-85`) returns on `caddyLoad` failure without updating the fingerprint, so running instances retry and fail every interval and keep serving their last good config, diverged from the bucket.
- `listFragmentAttrs` (`sync.go:107`) merges every object in the bucket ending in `.caddyfile`, at any depth and with any name, including ones that `/deploy` itself would never create. A stray or malicious object has the same effect.

A tenant can trigger the same lockout deterministically for a single victim without a race: the transpiler derives matcher names from the base path, so a tenant who deploys a fragment defining the victim's future matcher names (for example `@orders_v1_...`) makes the victim's later deploys fail Gate 2.

## Reproduction
Matcher collision, with the custom Caddy binary:

```sh
printf ':8080 {\n@m path /a/*\nroute @m {\n respond a\n}\n}\n' > one.cf      # validates
printf ':8080 {\n@m path /a/*\nroute @m {\n respond a\n}\n@m path /b/*\nroute @m {\n respond b\n}\n}\n' > two.cf
caddy adapt --config two.cf --adapter caddyfile --validate
# {"level":"error",...,"msg":"matcher is defined more than once: @m"}
```

The cross-instance race and the cold-start crash were not run (they need two instances and a restart), but the code paths above have no validation or precondition that would prevent them.

## Impact
Availability for all tenants: every subsequent deploy is rejected until an operator deletes the offending object by hand, and scale-up or a new revision fails because new instances cannot start. A tenant can also squat on another tenant's matcher names to stop it from deploying.

## Recommendation
- Validate the merged config at cold start and in `syncOnce` before loading. If it is invalid, identify and skip the failing fragment(s) (validate each fragment against the rest), log loudly, and keep serving the others rather than crashing or freezing.
- Make the persisted state consistent: after writing, re-read the bucket and re-validate, or use a single manifest object updated with a GCS `ifGenerationMatch` precondition so concurrent deploys retry instead of both succeeding.
- Prefix every tenant matcher name with a server-generated, per-project prefix (or nest each fragment in its own `route`, where named matchers are scoped) so tenants cannot collide.
- Only merge objects whose names match `<project>/<ServiceNameRE>.caddyfile`.

Regression test: put two individually valid fragments with the same matcher name in the fake GCS before starting the gateway and assert Caddy still starts and serves the non-conflicting routes.

## Progress
Fixed on release:
- Each fragment is wrapped in its own `handle` block by path ownership (SRV-02), which scopes its named matchers, so tenants' matcher names no longer collide.
- `/deploy` holds `caddygee-deploy.lock`, created with a does-not-exist precondition, from reading the bucket until the fragment is stored, so deploys on different instances can't both validate against a bucket missing the other's fragment. A lock older than 2 minutes is removed.
- Cold start, the sync loop, `check` and `/deploy` validate the merged config. If it doesn't load, fragments are added oldest first and each one that stops it loading is left out and logged, keeping its paths. A new deploy that doesn't load with the rest is rejected with 422.

Not done, by decision: merging only objects named `<project>/<service>.caddyfile`. The bucket is written only by `/deploy` and the deployment pipeline, so it is trusted.
