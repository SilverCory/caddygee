# SRV-04: Deploy validation errors echo Caddy's output, so `import` discloses server files and environment

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server /deploy gates |
| Location | `cmd/caddygee-server/main.go:275-303`, `cmd/caddygee-server/main.go:506-514`, `cmd/caddygee-server/main.go:592-602` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | tenant with deploy rights |
| CWE | CWE-209 Generation of Error Message Containing Sensitive Information |
| Status | Fixed on security/fixes (fragment policy; admin API on a Unix socket) |

## Summary
Every gate returns the raw stderr of `caddy adapt` or the admin API to the caller. A fragment containing `import <path>` makes `caddy adapt` read that file on the gateway, and the parse error quotes its first token. `/proc/self/environ` is one NUL-separated token, so the error returns the whole environment of the adapt subprocess, which inherits every secret given to caddygee-server. This works at deploy time, without the fragment ever being stored or loaded.

## Details
```go
http.Error(w, fmt.Sprintf("fragment validation failed: %v", err), http.StatusBadRequest)
```
(`main.go:277`), where `err` includes `strings.TrimSpace(string(out))` from `caddy adapt` (`main.go:509-511`). Gate 2 and Gate 3 do the same (`main.go:290`, `295`, `302`). `exec.Command` is run with a nil `Env`, so the subprocess inherits caddygee-server's environment (`DEBUG_SIGNING_KEY`, `CADDYGEE_*`, anything else set on the Cloud Run service). Gate 2 errors refer to the merged file, so they can also quote other tenants' fragment text.

## Reproduction
`/tmp/claude-1000/-home-cory-Documents-Workspaces-caddygee/5aa3a0ca-ede2-4566-afa6-f929f74e098b/scratchpad/review-SRV/repo/integration/srv_poc_test.go` and `srv_poc2_test.go`:

| Fragment | Response |
|---|---|
| `import /etc/passwd` | `400 fragment validation failed: exit status 1: {..."msg":"/etc/passwd:1: unrecognized directive: root:x:0:0:System"}` |
| `import /proc/self/environ` | `400 ... "/proc/self/environ:1: unrecognized directive: SHELL=...\u0000...\u0000..."`, the full environment of the subprocess (truncated here) |

## Impact
A tenant reads the gateway's environment variables and the first token of any readable file, without leaving a stored fragment behind. Secrets placed in environment variables (for example `DEBUG_SIGNING_KEY`, which lets the holder forge debug tokens) are exposed. SRV-01 reaches the same data at runtime; this path still works if runtime directives are later restricted but `import` is not.

## Recommendation
- Reject `import` (and `{$...}` environment substitution) in fragments, as part of the allowlist in SRV-01.
- Run `caddy adapt` with a minimal `cmd.Env` (only `PATH`, `HOME` and what the modules need for provisioning) and a working directory with nothing in it.
- Return a generic error with the fragment-relative line number to the caller, and keep the full Caddy output in the server log only.

Regression test: deploy `import /proc/self/environ` with a marker variable set and assert the response body does not contain it.

## Addendum: other disclosure paths
The system review also reproduced the leak without `import`: a fragment that uses `{$DEBUG_SIGNING_KEY}` as a directive name makes `caddy adapt` fail with an error naming the expanded value, and the 400 response echoes it. Any fix must stop echoing adapter output to the caller (log it server-side instead), not just block `import`.
