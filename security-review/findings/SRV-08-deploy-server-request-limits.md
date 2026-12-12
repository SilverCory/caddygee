# SRV-08: Deploy server has no HTTP timeouts, truncates large fragments silently, and holds a global lock across slow work

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | caddygee-server HTTP server |
| Location | `cmd/caddygee-server/main.go:152`, `cmd/caddygee-server/main.go:255`, `cmd/caddygee-server/main.go:268-304`, `cmd/caddygee-server/apikeys.go:80`, `cmd/caddygee-server/apikeys.go:209`, `cmd/caddygee-server/apikeys.go:418` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | any authenticated caller (any service account by default, SRV-03) |
| CWE | CWE-400 Uncontrolled Resource Consumption |
| Status | Open |

## Summary
Hardening gaps that make the deploy endpoint easy to stall and produce surprising behaviour.

## Details
| Issue | Location | Effect |
|---|---|---|
| `http.ListenAndServe` with no `ReadHeaderTimeout`, `ReadTimeout` or `WriteTimeout` | `main.go:152` | Slow clients hold connections and goroutines indefinitely when port 9090 is reachable |
| `io.ReadAll(io.LimitReader(r.Body, 1<<20))` | `main.go:255` | A body over 1 MiB is cut at 1 MiB with no error; if the truncated text still parses, a different fragment from the one sent is stored |
| `json.NewDecoder(r.Body)` with no `http.MaxBytesReader` | `apikeys.go:80`, `209`, `418`, `511` | Unbounded request bodies on the admin API |
| `s.mu` held across GCS list and read of every fragment, up to three `caddy adapt` subprocesses and the admin `/load` call | `main.go:268-304` | One caller with large fragments serialises every deploy and sync on the instance; the work is per request and uses no request-scoped timeout for the subprocesses |

## Reproduction
Not run. Read in code.

## Impact
Deploy availability for all tenants on an instance; a mismatch between what a client sent and what was stored.

## Recommendation
Use an `http.Server` with `ReadHeaderTimeout`, `ReadTimeout`, `WriteTimeout` and `MaxHeaderBytes`. Wrap bodies in `http.MaxBytesReader` and return 413 when exceeded. Run `caddy adapt` with `exec.CommandContext` and a deadline. Rate-limit deploys per project. Regression test: POST a 1 MiB + 1 byte fragment and expect 413.
