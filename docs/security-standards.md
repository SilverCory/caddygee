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
| Check what Caddy will do, not what the tenant wrote. Validate the adapted config's effective values (dial network and address, transport, proxy, health-check and resolver options), and check the address again when dialling, since DNS can change after the deploy | SRV-11, SRV-16 |
| Matchers in tenant config are allowlisted like handlers. Anything that can read the environment, files or other requests (CEL `expression`, placeholders) is refused in every form, not by matching a substring | SRV-13 |
| Ownership follows how Caddy routes: compare claims the way Caddy matches paths (globs, case folding, specificity order). Two owners' routes must never both match a request the path guard admits | SRV-12, SRV-21, TRN-18, POL-24 |
| Ownership is recorded explicitly. Never derive it from storage metadata a write can reset, such as an object's creation time | SRV-15 |
| A claim is released only when its owner deletes it, never because a validation or policy check failed | SYS-09 |
| A credential the gateway mints or receives reaches only the upstream it was meant for. Placeholders, later routes and copied headers can't read or forward it | SRV-14, AUTH-13 |
| Audiences and other identifiers are normalised (scheme, port, trailing dot) before they are compared or owned, and the gateway's own audience is reserved | SYS-11, AUTH-13 |
| IDs in shared collections (developers, products, apps) are scoped by tenant, so one tenant can't take or probe another's names | SRV-18, AUTH-17, CLI-19 |
| A client's claim about whom it acts for (such as `--owner-project`) is checked by the server, never trusted | CLI-11 |
| Tenants are served from separate browser origins, or the gateway scopes their cookies and sandboxes their HTML | SYS-13 |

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
| Destructive steps don't run after an earlier step in the same run failed, and inputs that are skipped (symlinks, unreadable files) are errors, not silently missing | CLI-15, CLI-16 |
| The transpiler and the runtime give a condition the same meaning: one parser and evaluator, or a differential fuzz target proving they agree. That covers escapes, globs, method and header case, repeated headers, numbers and unset variables | TRN-16, TRN-17, TRN-22, TRN-25, POL-25, POL-26 |
| Bundle content the transpiler doesn't model fails the transpile, including fault rules and elements of supported policies. Lists of policy types are checked against Apigee's real element names | TRN-21, TRN-24 |
| A value is read only from the source the policy names. A variable that resolves to empty is an error, never client data or a shared bucket | TRN-19, POL-27 |
| Units are converted explicitly, and an unknown unit is an error | TRN-20, AUTH-18 |
| Every route ends in a decision: a request a flow matches but nothing routes, or an endpoint with no RouteRule, gets an error, never another flow's or target's handling | TRN-23, TRN-26 |
| A failure in an external lookup (DNS, Firestore) fails closed, and a transient failure is never cached as a decision | SRV-17, SRV-19 |

### Authentication and authorisation

| Rule | Prevents |
|---|---|
| Tokens are checked for signature with a fixed algorithm, plus `iss`, `aud`, `exp` (required) and `nbf`. Missing claims fail | AUTH-03, AUTH-05, AUTH-07, SRV-07 |
| Authorisation is checked against identity fixed when the config is generated (for example the proxy's base path), never against request data that a rewrite can change | KNOWN-02, AUTH-02 |
| Revocation is honoured at every level (key, app, developer). Document cache windows and keep them short | XC-01, AUTH-10, CLI-04 |
| Every API on the deploy server checks the caller allowlist and scopes what it reads or writes to the caller's tenant | SRV-05 |
| A domain allowlist for Google identities checks the `hd` claim, and every email check requires `email_verified` to be true | AUTH-14 |
| Outbound fetches of keys and configuration (JWKS, callouts) don't follow redirects to other hosts | AUTH-15 |
| Revoking access revokes what was already handed out: removing a reader rotates the key it could read | CLI-12, CLI-13 |

### Untrusted data and resources

| Rule | Prevents |
|---|---|
| Client data is never expanded as a template or placeholder | POL-04 |
| Client data can't write trusted flow variables (`verifyapikey.*`, `environment.*`, and so on) | POL-05 |
| Every request-time loop, regex, script, buffer, map and cache has a bound: time, memory, size or entry count. Scripts get a hard CPU and memory limit, and a fresh state per request | POL-08, POL-09, POL-13, AUTH-04, SRV-08, SUP-02 |
| File paths from bundles are resolved inside the bundle directory, and symlinks out of it are rejected | CLI-06, POL-17 |
| Secrets, API keys and tokens never appear in logs, error messages or responses. Logs are written from fixed schemas (slog-schema structs), never by dumping requests, headers or query strings | SYS-01, SRV-04 |
| Errors returned to callers are generic. Details go to server logs | SRV-04 |
| Every log sink uses a fixed schema, including Caddy's own error log and error fields that carry resolved URLs | POL-21, SYS-08 |
| Conflict and error messages never name another tenant's paths, IDs or data | SRV-18, SRV-20 |
| Values from scripts are converted with limits on depth and cycles, and no tenant input can crash the process | POL-22 |
| Paths and methods are canonical before routing: `;` parameters, double encoding, overlong UTF-8, Unicode case folding and non-upper-case methods are rejected | POL-23, POL-24, TRN-22 |
| The client IP comes only from trusted proxies, read right to left | POL-28 |
| A memory budget that any client can fill is global, not per policy | AUTH-16 |

### Deploy and operations

| Rule | Prevents |
|---|---|
| Changes to shared config are serialised across instances, and validated before they're stored and again when loaded | SRV-06 |
| Deploys, auth failures and config changes are logged with who, what and when | SYS-03 |
| The container runs as non-root and holds only the binaries it needs. Internal ports listen on loopback | SUP-06 |
| Release builds reject the admin API unless it's on a Unix socket or loopback, and tenants can never reach it | SRV-01, SUP-01 |
| Work done at startup and under the deploy lock is bounded, and doesn't grow with DNS latency or the number of stored fragments. The lock outlives the work, or is renewed while it runs | SRV-16, SRV-17, SYS-12 |
| `--insecure` and similar local-testing switches only apply to loopback | CLI-17 |

### Supply chain

| Rule | Prevents |
|---|---|
| GitHub Actions are pinned to a full commit SHA. Each workflow and job declares least-privilege `permissions` | SUP-04 |
| Base images are pinned by digest and kept on a supported release | SUP-05 |
| `govulncheck` passes in CI. Reachable vulnerabilities block merging | SUP-02, SUP-03 |
| `go.mod` pins a `toolchain` on a supported Go patch release | SUP-03 |
| Credentials and Terraform state are never committed | SUP-08 |
| A `govulncheck` exception names the module and version it covers, not only the advisory ID | SUP-10 |
| A CI security check fails when its check fails (`shell: bash` for pipes), and the fuzz matrix runs every fuzz target, checking each exists | SUP-11 |
| The released image is the one CI tested. Build inputs (Dockerfile frontend, builder images) are pinned by digest | SUP-12 |
| There is one release path. Any other build or deploy path is removed or gated the same way | SUP-13 |
| No floating image tags. Attestation checks pin the repository and the workflow that signed the build | SUP-14 |

## Process

| Step | Requirement |
|---|---|
| Design | A change that adds a directive, policy option, Firestore collection, outbound call or deploy-server endpoint answers in its PR: which actor can control each input, and how is it scoped to one tenant? |
| Tests | Every fix adds a `TestSecurity_<ID>_*` test that fails without the fix, and is tried against variations of the attack, not only the reported one. A new policy or directive adds tests for the threat model above. A parser or evaluator adds a fuzz target |
| Two implementations | Where two pieces of code must agree (transpiler and runtime conditions, ownership claims and Caddy's routing, the fragment policy and what Caddy dials), a differential fuzz target checks they do |
| Test fakes | Fakes of GCS, Firestore and other services return the metadata real services do (such as `timeCreated`), so a test can't pass only because the fake leaves it out |
| Findings index | Run `security-review/index.sh` after adding a finding or changing a status |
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
go test ./internal/transpiler/ -run '^$' -fuzz FuzzBundleValueCannotEscapeDirective -fuzztime 60s
```
