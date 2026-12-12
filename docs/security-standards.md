# Security standards

The rules every change to caddygee must follow. They come from the [security review](../security-review/README.md). Each rule cites the findings it prevents, so you can read what went wrong. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

## Threat model

caddygee is one gateway shared by several tenants and exposed to the internet. A change is secure only if it holds against each of these, alone or combined.

| Actor | Trusted with | Must never be able to |
|---|---|---|
| Internet client | Nothing. It controls method, path, query, headers (including `X-Forwarded-*`) and body | Reach an upstream without passing that proxy's policies; reach another proxy's upstream; read secrets, keys, flow variables or other users' data; exhaust the gateway |
| Tenant (deploys proxies) | Its own proxies under its own base paths | Affect another tenant's routes, keys, quota, KVMs or logs; reach the admin API, the deploy server, the metadata server or the filesystem; use the gateway's identity beyond its own upstreams; widen its own access |
| Bundle author | The content of one bundle | Do anything its tenant couldn't, including through values copied into generated config |
| Operator | Gateway configuration and deployment | n/a: protect against operator mistakes by failing closed (see [Fail closed](#fail-closed)) |

Treat every tenant as a hostile client of the gateway, not as a trusted operator.

## Rules

### Tenant isolation

| Rule | Prevents |
|---|---|
| Tenants never supply raw Caddyfile or JSON config. The server generates config from a structured input it validates | SRV-01, SRV-02, SRV-04, TRN-01 |
| Every value from a bundle or tenant written into generated config is escaped for its context, or rejected if no escaping exists. Never build config with string concatenation alone | TRN-01 |
| A base path belongs to one tenant. A deploy that claims or overlaps another tenant's base path is rejected | SRV-02, SRV-06, TRN-08 |
| Every proxy's routes are scoped to its base path and end in a terminal response. No request leaves a proxy's route to reach another's | KNOWN-01, TRN-08, SYS-02 |
| Anything stored or counted at runtime (Firestore documents, KVM names, quota counters, products and apps, caches) is keyed by tenant. A tenant can't name another tenant's data | SYS-04, POL-03, POL-11, AUTH-01, CLI-01, CLI-02 |
| The gateway's own identity (ID tokens, service account) is used only for audiences and URLs allowed for that tenant | POL-02 |
| A tenant can't reach loopback, link-local, metadata or internal addresses, in routes or callouts | SRV-01, POL-02, POL-12 |

### Fail closed

| Rule | Prevents |
|---|---|
| A policy the gateway can't run fails the transpile, or the deploy if it gets that far. It is never skipped or turned into a comment | TRN-02, TRN-07, AUTH-03, TRN-09, POL-07 |
| A condition that can't be fully translated or parsed fails the transpile, or the deploy. It is never skipped, never matches everything, and is never treated as true or false in its place | TRN-03, TRN-04, TRN-05, TRN-06, POL-05, POL-06 |
| Unknown Caddyfile subdirectives are an error | AUTH-09 |
| An empty allowlist denies everyone | SRV-03, AUTH-05 |
| Errors from Firestore, JWKS, Secret Manager or any other dependency reject the request. A policy may not pass requests through on error | POL-10, POL-15, AUTH-06 |
| Debug or bypass switches (`CADDYGEE_BYPASS_*`) aren't compiled into release builds, or refuse to start when a production config is present | SRV-07, AUTH-08 |
| A request no route handles gets an error status, never an empty 200 | SYS-02 |
| A destructive operation such as `--prune` refuses to run on an empty or unexpectedly small input | CLI-03 |

### Authentication and authorisation

| Rule | Prevents |
|---|---|
| Tokens are checked for signature with a fixed algorithm, plus `iss`, `aud`, `exp` (required) and `nbf`. Missing claims fail | AUTH-03, AUTH-05, AUTH-07, SRV-07 |
| Authorisation is checked against identity fixed when the config is generated (for example the proxy's base path), never against request data that a rewrite can change | KNOWN-02, AUTH-02 |
| Revocation is honoured at every level (key, app, developer). Document cache windows and keep them short | XC-01, AUTH-10, CLI-04 |
| Every API on the deploy server checks the caller allowlist and scopes what it reads or writes to the caller's tenant | SRV-05 |

### Untrusted data and resources

| Rule | Prevents |
|---|---|
| Client data is never expanded as a template or placeholder | POL-04 |
| Client data can't write trusted flow variables (`verifyapikey.*`, `environment.*`, and so on) | POL-05 |
| Every request-time loop, regex, script, buffer, map and cache has a bound: time, memory, size or entry count. Scripts get a hard CPU and memory limit, and a fresh state per request | POL-08, POL-09, POL-13, AUTH-04, SRV-08, SUP-02 |
| File paths from bundles are resolved inside the bundle directory, and symlinks out of it are rejected | CLI-06, POL-17 |
| Secrets, API keys and tokens never appear in logs, error messages or responses. Logs are written from fixed schemas (slog-schema structs), never by dumping requests, headers or query strings | SYS-01, SRV-04 |
| Errors returned to callers are generic. Details go to server logs | SRV-04 |

### Deploy and operations

| Rule | Prevents |
|---|---|
| Changes to shared config are serialised across instances, and validated before they're stored and again when loaded | SRV-06 |
| Deploys, auth failures and config changes are logged with who, what and when | SYS-03 |
| The container runs as non-root and holds only the binaries it needs. Internal ports listen on loopback | SUP-06 |
| Release builds reject the admin API unless it's on a Unix socket or loopback, and tenants can never reach it | SRV-01, SUP-01 |

### Supply chain

| Rule | Prevents |
|---|---|
| GitHub Actions are pinned to a full commit SHA. Each workflow and job declares least-privilege `permissions` | SUP-04 |
| Base images are pinned by digest and kept on a supported release | SUP-05 |
| `govulncheck` passes in CI. Reachable vulnerabilities block merging | SUP-02, SUP-03 |
| `go.mod` pins a `toolchain` on a supported Go patch release | SUP-03 |
| Credentials and Terraform state are never committed | SUP-08 |

## Process

| Step | Requirement |
|---|---|
| Design | A change that adds a directive, policy option, Firestore collection, outbound call or deploy-server endpoint answers in its PR: which actor can control each input, and how is it scoped to one tenant? |
| Tests | Every fix adds a `TestSecurity_<ID>_*` test that fails without the fix. A new policy or directive adds tests for the threat model above. A parser or evaluator adds a fuzz target |
| Open findings | Tests for unfixed findings call `securitytest.Open(t, "<ID>")`. Remove the call in the fixing change. CI lists every open skip, so none is forgotten |
| Review | A PR touching anything in [Rules](#rules) is reviewed against this document |
| CI | `go vet`, `go test -race`, the security tests, short fuzz runs, `govulncheck` and the repository checks all pass before merge |
| Disclosure | Report and fix vulnerabilities privately ([SECURITY.md](../SECURITY.md)). Don't describe unfixed vulnerabilities in public issues, PRs or commit messages |

## Running the security tests

```bash
# Security tests; open findings are skipped
go test ./... -run TestSecurity

# Run open findings too, to see what is still vulnerable
CADDYGEE_SECURITY_RUN_OPEN=1 go test ./... -run TestSecurity

# Integration security tests (Firestore-backed ones need the emulator)
FIRESTORE_EMULATOR_HOST=127.0.0.1:8681 go test -tags integration ./integration/ -run TestSecurity

# Fuzz one target for a minute
go test ./internal/transpiler/ -run '^$' -fuzz FuzzEmitCaddyfile -fuzztime 60s
```
