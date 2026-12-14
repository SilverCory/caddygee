# Security standards

The rules every change to caddygee must follow. They come from the [security review](../security-review/README.md). Each rule cites the published findings it prevents, or the test that enforces it, so you can read what went wrong. Rules for findings that are still open are added when the fix is published. To report a vulnerability, see [SECURITY.md](../SECURITY.md).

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

| Rule | Findings or tests |
|---|---|
| Tenants never supply raw Caddyfile or JSON config. The server generates config from a structured input it validates | SRV-01, SRV-02, SRV-04, TRN-01 |
| Every value from a bundle or tenant written into generated config is escaped for its context, or rejected if no escaping exists. Never build config with string concatenation alone | TRN-01 |
| A base path belongs to one tenant. A deploy that claims or overlaps another tenant's base path is rejected | SRV-02, SRV-06, TRN-08 |
| Every proxy's routes are scoped to its base path and end in a terminal response. No request leaves a proxy's route to reach another's | KNOWN-01, TRN-08, SYS-02 |
| Anything stored or counted at runtime (Firestore documents, KVM names, quota counters, products and apps, caches) is keyed by tenant. A tenant can't name another tenant's data | POL-03, POL-11, AUTH-01, CLI-01, CLI-02 |
| The gateway's own identity (ID tokens, service account) is used only for audiences and URLs allowed for that tenant | POL-02 |
| A tenant can't reach loopback, link-local, metadata or internal addresses, in routes or callouts | SRV-01, POL-02 |
| Check what Caddy will do, not what the tenant wrote. Validate the adapted config's effective values (dial network and address, transport, proxy, health-check and resolver options), and check the address again when dialling, since DNS can change after the deploy | SRV-11, SRV-16 |
| Matchers in tenant config are allowlisted like handlers. Anything that can read the environment, files or other requests (CEL `expression`, placeholders) is refused in every form, not by matching a substring | SRV-13 |
| Top-level path claims are fixed prefixes of ASCII letters, digits and `._~-`. Glob, escape and non-ASCII patterns are refused, so a claim can't match paths Caddy routes to another tenant | SRV-12 |
| Ownership is recorded explicitly. Never derive it from storage metadata a write can reset, such as an object's creation time | SRV-15 |
| A credential the gateway mints reaches only the upstream it was meant for. Placeholders, later routes and copied headers can't read or forward it | SRV-14 |

### Fail closed

| Rule | Findings or tests |
|---|---|
| A policy the gateway can't run fails the transpile, or the deploy if it gets that far. It is never skipped or turned into a comment | TRN-02, TRN-07, AUTH-03 |
| A condition that can't be fully translated or parsed fails the transpile, or the deploy. It is never skipped, never matches everything, and is never treated as true or false in its place | TRN-03, TRN-04, TRN-05, TRN-06, POL-05, POL-06 |
| An empty allowlist denies everyone | SRV-03, AUTH-05 |
| An error from Firestore or another dependency rejects the request. A policy may not pass requests through on error | POL-10 |
| A request no route handles gets an error status, never an empty 200 | SYS-02 |
| A destructive operation such as `--prune` refuses to run on an empty or unexpectedly small input | CLI-03 |
| The transpiler and the runtime give a condition the same meaning: one literal scanner, or a differential fuzz target proving they agree. That covers escapes and whitespace in literals | TRN-16 |
| A value is read only from the source the policy names | TRN-19 |

### Authentication and authorisation

| Rule | Findings or tests |
|---|---|
| Tokens are checked for signature with a fixed algorithm, and for the `iss` and `aud` claims the policy configures | AUTH-03, AUTH-05 |
| Authorisation is checked against identity fixed when the config is generated (for example the proxy's base path), never against request data that a rewrite can change | KNOWN-02, AUTH-02 |
| Revocation is honoured at every level (key, app, developer) | XC-01 |
| Every API on the deploy server checks the caller allowlist and scopes what it reads or writes to the caller's tenant | SRV-05 |
| Outbound fetches of keys (JWKS) don't follow redirects to other hosts | AUTH-15 |

### Untrusted data and resources

| Rule | Findings or tests |
|---|---|
| Client data is never expanded as a template or placeholder | POL-04 |
| Client data can't write trusted flow variables (`verifyapikey.*`, `environment.*`, and so on) | POL-05 |
| Every request-time loop, regex, buffer, map and cache has a bound: time, memory, size or entry count | AUTH-04, POL-20, TRN-12, SUP-02 |
| Secrets, API keys and tokens never appear in logs, error messages or responses. Logs are written from fixed schemas (slog-schema structs), never by dumping requests, headers or query strings | SYS-01, SRV-04 |
| Errors returned to callers are generic. Details go to server logs | SRV-04 |
| Paths are canonical before routing: encoded slashes, backslashes, dots and dot or empty segments are rejected | SYS-06 |

### Deploy and operations

| Rule | Findings or tests |
|---|---|
| Changes to shared config are serialised across instances, and validated before they're stored and again when loaded | SRV-06 |
| The container runs as non-root. The deploy port isn't exposed or bound to all interfaces | `TestFinalImageRunsAsNonRoot`, `TestDeployPortNotExposedOrBoundToAllInterfaces` |
| Release builds reject the admin API unless it's on a Unix socket or loopback, and tenants can never reach it | SRV-01, SUP-01 |
| Work done at startup and under the deploy lock is bounded, and doesn't grow with DNS latency or the number of stored fragments | SRV-16 |

### Supply chain

| Rule | Findings or tests |
|---|---|
| GitHub Actions are pinned to a full commit SHA. Each workflow and job declares least-privilege `permissions` | SUP-04 |
| The release workflow is gated on the tests and serialised | SUP-09 |
| `govulncheck` passes in CI. Reachable vulnerabilities block merging | SUP-02, SUP-03 |
| `go.mod` pins a `toolchain` on a supported Go patch release | SUP-03 |
| Credentials and Terraform state are never committed | `TestNoCredentialFilesTracked` |
| A CI security check fails when its check fails (`shell: bash` for pipes), and the fuzz matrix runs every fuzz target, checking each exists | SUP-11 |

## Process

| Step | Requirement |
|---|---|
| Design | A change that adds a directive, policy option, Firestore collection, outbound call or deploy-server endpoint answers in its PR: which actor can control each input, and how is it scoped to one tenant? |
| Tests | Every fix adds a `TestSecurity_<ID>_*` test that fails without the fix, and is tried against variations of the attack, not only the reported one. A new policy or directive adds tests for the threat model above. A parser or evaluator adds a fuzz target |
| Two implementations | Where two pieces of code must agree (transpiler and runtime conditions, ownership claims and Caddy's routing, the fragment policy and what Caddy dials), a differential fuzz target checks they do |
| Test fakes | Fakes of GCS, Firestore and other services return the metadata real services do (such as `timeCreated`), so a test can't pass only because the fake leaves it out |
| Findings index | Run `security-review/index.sh` after adding a finding or changing a status |
| New findings | File the finding as a draft security advisory with a test that reproduces it, and develop the fix privately. The fix PR adds the test to the tree, publishes the finding file in `security-review/findings/`, and adds the rules it implies to this document. Nothing in the repository names a finding before then |
| Review | A PR touching anything in [Rules](#rules) is reviewed against this document |
| CI | `go vet`, `go test -race`, the security tests, short fuzz runs, `govulncheck` and the repository checks all pass before merge. `TestFindingReferencesArePublished` fails when any file names a finding that has no file in `security-review/findings/` |
| Disclosure | Report and fix vulnerabilities privately ([SECURITY.md](../SECURITY.md)). Don't describe unfixed vulnerabilities in public issues, PRs or commit messages |

## Running the security tests

```bash
# Security tests
go test ./... -run TestSecurity

# Check that no file names an unpublished finding
go test ./internal/securitytest/ -run TestFindingReferencesArePublished

# Integration security tests (Firestore-backed ones need the emulator)
FIRESTORE_EMULATOR_HOST=127.0.0.1:8681 go test -tags integration ./integration/ -run TestSecurity

# Fuzz one target for a minute
go test ./internal/transpiler/ -run '^$' -fuzz FuzzBundleValueCannotEscapeDirective -fuzztime 60s
```
