# SRV-09: Startup reads a non-atomically written Caddyfile, and caddygee-server is not supervised after Caddy starts

| Field | Detail |
|---|---|
| Severity | Informational |
| Confidence | Likely (read in code, not run) |
| Component | entrypoint.sh, caddygee-server cold start |
| Location | `entrypoint.sh:14-29`, `cmd/caddygee-server/main.go:557-566`, `cmd/caddygee-server/sync.go:86`, `Dockerfile:47-48` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | none (reliability and hardening) |
| CWE | CWE-362 Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition') |
| Status | Open |

## Summary
`entrypoint.sh` starts Caddy as soon as the Caddyfile exists, but caddygee-server writes it with `os.WriteFile`, which creates the file before writing its content. Once Caddy has started, caddygee-server runs unsupervised. Neither issue fails open, but both can leave an instance serving the wrong config without anything noticing.

## Details
- `entrypoint.sh:18-21` polls `[ ! -f "$CADDYFILE_PATH" ]` once a second. `os.WriteFile` (`main.go:560`) truncates or creates then writes, so Caddy can read an empty or partial file. An empty file starts Caddy with no routes; because `loadedFingerprint` and `loadedHash` were already set (`main.go:563-566`), `syncOnce` treats the instance as up to date and does not reload it until the bucket changes. A partial file makes Caddy exit. The window is small.
- After `exec caddy run`, caddygee-server is an orphaned background child. It gets no `SIGTERM` on shutdown, and if it exits (for example `log.Fatalf` on a port conflict, `main.go:153`) Caddy keeps serving with no `/deploy` and no sync, and the instance silently drifts from the bucket.
- `/etc/caddy` is owned by the `caddy` user (`Dockerfile:47-48`), so the serving process can rewrite its own config file. The admin API already allows that (SRV-01), so this only matters once SRV-01 is fixed.

## Reproduction
Not run. Read in code.

## Impact
An instance can serve no routes or a stale config until the next bucket change. No security boundary is crossed directly.

## Recommendation
Write the Caddyfile to a temp file in the same directory and `os.Rename` it into place. Start Caddy from caddygee-server (or a small supervisor) so either process exiting stops the container, and forward signals. Make the config directory read-only to the Caddy process once the admin API is the only reload path.

## Progress
Partly fixed on `release` with SRV-16: the Caddyfile is written to a temporary file and renamed, so Caddy never reads a half-written file, and `entrypoint.sh` waits for it as long as caddygee-server runs. `TestSecurity_SRV09_CaddyfileWrittenAtomically` now always runs. Still open: caddygee-server isn't supervised after Caddy starts.
