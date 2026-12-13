# SUP-06: Container runtime hardening gaps: no supervision of caddygee-server, shared uid, deploy port on all interfaces, extra tools

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | Dockerfile / entrypoint.sh / caddygee-server listener |
| Location | `entrypoint.sh:13-14`, `entrypoint.sh:29`, `Dockerfile:42-62`, `cmd/caddygee-server/main.go:152`, `internal/transpiler/emitter_caddyfile.go:68-70`, `cmd/caddygee-server/main.go:323`, `cmd/caddygee-server/main.go:560`, `cmd/caddygee-server/main.go:587` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | n/a (defense in depth); tenant or bundle author after another bug |
| CWE | CWE-250 Execution with Unnecessary Privileges |
| Status | Open |

## Summary
The image does run as a non-root user (`caddy`, uid 100), and binaries are root-owned with mode 0755, which is good. Several weaker points remain. caddygee-server runs unsupervised: if it dies, Caddy keeps passing health checks and serving a stale config with no sync. Both processes share one uid, which can rewrite the Caddyfile. The deploy server binds every interface. The image ships `sh`, `wget`, `nc`, `apk` and the unused `caddygee-cli`.

## Details
- `entrypoint.sh:13` starts `caddygee-server &`, and `:29` `exec`s Caddy as PID 1. Nothing watches the server. When it exits (for example `log.Fatalf` at `main.go:153`), Caddy keeps serving the last config and `/health` (answered by Caddy) stays 200. The instance stops running the periodic GCS sync (`sync.go`), so a fragment removed or fixed in the bucket, such as a revoked tenant route or a security fix, keeps being served on that instance until it recycles. Caddy as PID 1 doesn't reap children either, so the dead server stays as a zombie.
- One uid for both processes: `/etc/caddy` and `/etc/caddy/Caddyfile` are owned by `caddy` and mode 0644, written at `main.go:323`, `:560` and `:587`. The internet-facing Caddy process, which runs bundle JavaScript and tenant config, has write access to the file the next cold start trusts, and to the admin socket (see SUP-01).
- `main.go:152` binds `":"+port`, which is every interface, and `Dockerfile:58` does `EXPOSE 9090`. On Cloud Run only `$PORT` is routed, so this is harmless there. Run with `docker run -P`, on Kubernetes or under Compose, though, `/deploy`, `/debug-token` and the API key admin routes are reachable directly, without going through Caddy. Caddy's own route is hard-coded to `localhost:9090` (`emitter_caddyfile.go:69`), so setting `DEPLOY_PORT` breaks `/deploy` rather than moving it.
- The final image contains busybox `sh`, `wget`, `nc`, `apk` and `/usr/bin/caddygee-cli`. Only `sh` is needed, by the entrypoint. The tools are a ready-made toolkit for any code-execution bug.
- There is no `HEALTHCHECK`. Cloud Run ignores it, so I note it only for other runtimes.

## Reproduction
Built the production image (`docker build -t caddygee-sup-review:local .`) and ran it with no `CONFIG_BUCKET`:

```text
$ id                      -> uid=100(caddy) gid=101(caddy)
$ cat /etc/alpine-release -> 3.21.10
$ which wget nc apk       -> /usr/bin/wget /usr/bin/nc /sbin/apk
$ netstat -tlnp
tcp 127.0.0.1:2019 LISTEN 1/caddy
tcp :::8080        LISTEN 1/caddy
tcp :::9090        LISTEN 7/caddygee-server
$ ls -la /etc/caddy/Caddyfile -> -rw-r--r-- caddy caddy
$ kill $(pidof caddygee-server); ps
    1 caddy  caddy run --config /etc/caddy/Caddyfile ...
    7 caddy  [caddygee-server]          # zombie
$ wget -S http://localhost:8080/health -> HTTP/1.1 200 OK
```

## Impact
A crashed deploy server turns into stale, unsynced routing that the platform can't see. The other items widen the blast radius of a separate bug but aren't exploitable alone.

## Recommendation
- Run both processes under a minimal init (`tini` or `dumb-init`) and exit the container when either child exits, e.g. `wait -n` in the entrypoint, then `kill` the other. Alternatively, point Cloud Run's startup and liveness probe at an endpoint that checks both processes and the last successful sync time.
- Bind the deploy server to loopback (`127.0.0.1:`+port), drop `EXPOSE 9090`, and have the emitter use the configured deploy port.
- Run caddygee-server and Caddy as separate uids. Write the Caddyfile to a directory owned by the server's uid that Caddy can read but not write.
- Use a distroless or scratch runtime: replace `entrypoint.sh` with a tiny Go supervisor, and drop `caddygee-cli` from the image, or ship it in a separate image.
- Regression check: a container test that kills caddygee-server and expects the container to exit, or the health check to fail.

## Progress
Partly fixed on release: Caddy's `/deploy` route now forwards to `127.0.0.1:<DEPLOY_PORT>`, so setting `DEPLOY_PORT` moves it instead of breaking it, and the server refuses a `DEPLOY_PORT` that isn't a port number. The rest of this finding is open.
