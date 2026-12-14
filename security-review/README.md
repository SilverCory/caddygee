# Security review

A full review of caddygee covering:
- the deploy server
- the transpiler
- the policy modules
- the CLI and consumers sync
- supply chain and CI
- how they work together as a shared gateway for several tenants

Open findings are tracked privately as GitHub security advisories, so they aren't listed here. A finding is published in [findings/](findings/) when its fix lands. To report a new one, see [SECURITY.md](../SECURITY.md).

There have been two rounds:

| Round | Reviewed | Brief |
|---|---|---|
| 1 | master and PRs #10 and #11 | [BRIEF.md](BRIEF.md) records the scope, threat model and method |
| 2 | `release`, with the round 1 fixes | [BRIEF-2.md](BRIEF-2.md) adds re-checking every round 1 fix |

Each fixed issue has its own file in [findings/](findings/). `index.sh` rebuilds the counts and the table below from the finding files; run it after adding a finding or changing a status.

## Round 2 summary

Round 2 found that several round 1 fixes hold against the original attack but not against variations of it. These published findings show the pattern:

| Theme | Findings |
|---|---|
| The fragment policy checks text and values the tenant chose, so other forms of the same thing get through: upstreams written as `tcp/…`, proxy and resolver options, health checks, DNS that changes after the deploy, and CEL `ph()` reads of env and files | SRV-11, SRV-13, SRV-14 |
| Path ownership doesn't match Caddy's routing: glob patterns, and overwrites resetting an object's age | SRV-12, SRV-15 |
| The transpiler and the runtime `when` evaluator disagree, or the transpiler drops content, so security steps are skipped on some requests | TRN-16, TRN-19 |
| Startup and deploys that grow with DNS latency | SRV-16 |

| Severity | Count |
|---|---|
| Critical | 4 |
| High | 21 |
| Medium | 31 |
| Low | 6 |
| Informational | 0 |

## Where to start

Most fixed findings fall into three groups. Read one of each to see how the gateway defends against a hostile tenant:

| Principle | What it means | Start with |
|---|---|---|
| Don't accept raw Caddyfile from tenants | The server checks every fragment against a policy, and the transpiler quotes every bundle value for the Caddyfile | SRV-01, TRN-01, SRV-04 |
| Carry the tenant into every route and module | Base paths are owned by one tenant. Firestore paths, KVM names and token audiences are scoped to the tenant | SRV-02, AUTH-01, POL-02, POL-03, CLI-01 |
| Fail closed | Unsupported policies, conditions that can't be translated, an empty allowlist and unmatched requests reject the request or fail the deploy | TRN-02, TRN-03, TRN-06, SRV-03, SYS-02 |

Fixing findings one at a time doesn't close a class. For example, allowlisting Caddy directives for SRV-01 still leaves the policy modules' own settings, such as `kvm collection` and `service_callout audience`, as ways to reach other tenants (POL-02, POL-03).

## Findings

| ID | Severity | Title | Affects | Status |
|---|---|---|---|---|
| [KNOWN-01](findings/KNOWN-01-preflow-policies-never-run.md) | Critical | PreFlow policies never run, and would apply to every proxy if they did | master (fixed in the fix/preflow-scope working tree) | Fixed on security/fixes (from fix/preflow-scope); advisory GHSA-jwh6-crp5-pg6r |
| [SRV-01](findings/SRV-01-tenant-fragment-unrestricted-caddyfile.md) | Critical | Tenant fragments are unrestricted Caddyfile, exposing the admin API, secrets, files and the metadata server | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (fragment policy; admin API on a Unix socket) |
| [SRV-11](findings/SRV-11-upstream-policy-bypasses-reach-metadata-server.md) | Critical | The fragment upstream policy can be bypassed to reach the metadata server, loopback and the VPC | release | Fixed on release (static allowlist of reverse_proxy, transport and upstream forms with no DNS; Caddy, service_callout and JWKS clients refuse internal addresses at connect time) |
| [SUP-01](findings/SUP-01-admin-api-reachable-from-fragments.md) | Critical | Caddy admin API on TCP loopback with no auth is reachable through a tenant fragment | master, fix/preflow-scope, #10, #11 | Duplicate of SRV-01; fixed with it on security/fixes |
| [AUTH-01](findings/AUTH-01-api-key-no-tenant-binding.md) | High | API keys are not bound to a tenant, so a product with empty or `/` base paths unlocks every proxy on the gateway | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (apps and products bound to a project; a `/` product still covers its own project's routes, see CLI-05) |
| [AUTH-02](findings/AUTH-02-pr10-base-path-lost-in-subroutes.md) | High | PR #10 base_path is not set on flow-level VerifyAPIKey once merged with the PreFlow fix, so K-2 comes back | #10 merged with fix/preflow-scope (whichever lands second); #10 alone for hand-written routes | Fixed on release (base_path set inside nested flow routes; verify_api_key without base_path fails closed) |
| [KNOWN-02](findings/KNOWN-02-api-key-product-matched-on-rewritten-path.md) | High | API key products matched against a path rewrites can change | master; the closed PR #9 made it worse; PR #10 fixes it | Fixed on release (PR #10 merged; base_path required, also inside nested flow routes) |
| [POL-01](findings/POL-01-preflow-pathsuffix-full-path.md) | High | PreFlow `when` conditions see the full path as `proxy.pathsuffix`, so path-guarded PreFlow steps are skipped | fix/preflow-scope (on master PreFlow does not run at all, K-1) | Fixed on release (flow_state takes the base path from the transpiler and fixes cleaned request.path and proxy.pathsuffix (base path removed) at request start) |
| [POL-02](findings/POL-02-callout-id-token-any-audience-any-url.md) | High | `service_callout` and `google_auth` send the gateway's ID token for any audience to any URL | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (audience bound to the destination host over HTTPS; each audience owned by one project) |
| [POL-03](findings/POL-03-kvm-unscoped-firestore-read.md) | High | KVM `map_name` and `collection` are unscoped, so a proxy can read any tenant's KVM or any Firestore document | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (maps stored per project; collection not settable; gateway flow variables protected) |
| [SRV-02](findings/SRV-02-tenant-can-hijack-other-tenants-and-deploy.md) | High | A tenant's fragment can take over other tenants' paths and steal deploy ID tokens sent to /deploy | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (path ownership; each fragment wrapped in its own handle block) |
| [SRV-03](findings/SRV-03-empty-allowlist-allows-any-service-account.md) | High | Unset CADDYGEE_ALLOWED_CALLERS lets any Google service account in any project deploy | master, fix/preflow-scope, #10, #11 | Fixed on release (an empty or unset CADDYGEE_ALLOWED_CALLERS denies every /deploy caller) |
| [SRV-10](findings/SRV-10-fragment-can-take-gateway-offline.md) | High | One tenant fragment can take the whole gateway, including /deploy, offline or rewrite every tenant's errors | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (fragment policy; admin API on a Unix socket) |
| [SRV-12](findings/SRV-12-glob-path-claims-hijack-other-tenants.md) | High | Glob characters in a path matcher take another tenant's paths past the ownership check | release | Fixed on release (top-level path matchers must be fixed prefixes of ASCII letters, digits and `._~-`, so glob, escape and non-ASCII patterns are refused in fragments and CADDYGEE_PATH_OWNERS) |
| [SRV-13](findings/SRV-13-cel-expression-reads-env-and-files.md) | High | CEL expression matchers read the gateway's environment variables and files | release | Fixed on release (matchers allowlisted; CEL expressions parsed and limited to transpiler forms with literal, allowlisted request placeholders) |
| [SRV-15](findings/SRV-15-path-ownership-follows-last-write.md) | High | Path ownership uses the object's last write time, so a tenant can take another tenant's paths | release | Fixed on release (each claim's time is recorded in the fragment object's caddygee-claimed-at metadata, carried forward on redeploy, and ownership is decided per claim from it, not from timeCreated) |
| [SRV-16](findings/SRV-16-policy-dns-lookups-stall-startup-and-sync.md) | High | DNS lookups in the fragment policy let one tenant stall every instance's startup and sync | release | Fixed on release (fragment policy no longer resolves DNS; addresses are checked when Caddy connects; cold start checks fragments concurrently and starts Caddy without tenant routes after COLD_START_TIMEOUT, sync no longer holds the deploy mutex while checking, and fragments are limited in size, routes and upstreams) |
| [SYS-06](findings/SYS-06-encoded-traversal-path-disagreement.md) | High | An encoded `..%2f` routes by the cleaned path while `verify_api_key` and `strip_prefix` use the raw one, so another proxy's key is accepted | master, fix/preflow-scope (key bypass); #10 only for routes whose `verify_api_key` has no `base_path` (see AUTH-02), and for the unstripped upstream path | Fixed on release (the gateway answers 400 to encoded slashes, backslashes, dots and dot or empty segments before any route runs) |
| [TRN-01](findings/TRN-01-caddyfile-injection-from-bundle-values.md) | High | Bundle XML values are written into the Caddyfile unescaped, so a bundle can add arbitrary directives and routes | master, fix/preflow-scope, #10, #11 | Fixed on release (every bundle value is quoted for the Caddyfile or the transpile fails naming the policy and field; `{$` refused; base paths, target URLs and header names validated) |
| [TRN-02](findings/TRN-02-unsupported-policies-silently-dropped.md) | High | Unsupported or unresolvable policies are emitted as comments, so auth policies silently become no-ops | master, fix/preflow-scope, #10, #11 | Fixed on release (unsupported policies, missing Step policies and duplicates fail the transpile; --skip-policy drops named non-security policies only) |
| [TRN-03](findings/TRN-03-untranslatable-flow-condition-matches-everything.md) | High | A flow condition that fails to translate, fully or partly, becomes a broader matcher and captures other flows' traffic | master, fix/preflow-scope, #10, #11 | Fixed on release (flow conditions translate exactly, using CEL expressions for OR, NOT and query parameters, or fail the transpile) |
| [TRN-04](findings/TRN-04-matchespath-glob-semantics.md) | High | MatchesPath globs are copied verbatim into Caddy `path`, where `/**` matches one segment and a trailing `/*` matches many | master, fix/preflow-scope, #10, #11 | Fixed on release (MatchesPath globs become anchored RE2 path_regexp with Apigee segment semantics) |
| [TRN-06](findings/TRN-06-when-evaluator-unknown-operators-truthy.md) | High | The `when` evaluator treats unknown operators, `&&` and `||` as a truthy variable test and ignores the rest of the expression | master, fix/preflow-scope, #10, #11 | Fixed on release (when parses conditions with a full Apigee grammar once at provision; a condition it can't parse fails provisioning, so the deploy is rejected) |
| [TRN-16](findings/TRN-16-condition-literal-escapes-rewritten.md) | High | The transpiler strips backslashes and collapses whitespace in condition literals, so `\d` and `\.` change meaning in flow matchers | release | Fixed on release (one literal scanner for flow matchers and `when`: only the delimiting quote is escaped, whitespace in literals kept) |
| [TRN-19](findings/TRN-19-extractvariables-ignores-source.md) | High | ExtractVariables reads the client's request whatever `<Source>` or `<Variable name>` the policy names | release | Fixed on release (`<Source>` other than request/message, unmodelled sources and unreadable `<Variable name>` fail the transpile; `<Variable name>` reads that variable via `variable_pattern`) |
| [AUTH-03](findings/AUTH-03-verifyjwt-dropped-claim-checks.md) | Medium | VerifyJWT `<Audience ref>`, `<Issuer ref>`, `<Subject>` and `<AdditionalClaims>` are silently dropped, leaving the policy more permissive than Apigee | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_jwt enforces ref Issuer and Audience, Subject and AdditionalClaims; any other VerifyJWT element or attribute fails the transpile) |
| [AUTH-04](findings/AUTH-04-api-key-negative-cache-unbounded.md) | Medium | Random API keys grow the verify_api_key cache without bound and each costs a Firestore read | master, fix/preflow-scope, #10, #11 | Fixed on release (API key, app, developer and product caches are LRU-bounded; not-found entries live 10s in their own smaller budget) |
| [AUTH-05](findings/AUTH-05-google-idtoken-empty-allowlist-open.md) | Medium | `verify_google_idtoken` with no allowed_emails accepts any Google account on the internet | master, fix/preflow-scope, #10, #11 | Fixed on release (allowed_emails is required by the transpiler and at provision; exact or anchored *@domain matching, case-insensitive) |
| [AUTH-11](findings/AUTH-11-gateway-audience-id-token-forwarded-upstream.md) | Medium | Callers' gateway-audience ID tokens are forwarded to tenant upstreams, which can replay them against /deploy and other proxies | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_google_idtoken removes the Authorization header after verifying it unless forward_token is set) |
| [AUTH-12](findings/AUTH-12-duplicate-authorization-headers-forwarded.md) | Medium | Only the first Authorization header is verified, but every Authorization header is forwarded upstream | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_jwt, verify_google_idtoken and verify_api_key reject a request carrying more than one credential value with 401) |
| [CLI-01](findings/CLI-01-consumers-prune-project-global.md) | Medium | `consumers sync --prune` deletes every other pipeline's apps, keys, secrets and products in the project | #11 | Fixed on release (prune only removes the owner project's documents) |
| [CLI-02](findings/CLI-02-consumers-name-collision-takeover.md) | Medium | Consumers file with a colliding folder name takes over another owner's key secret readers and product | #11 | Fixed on release (sync refuses a key secret without its `managed-by` label or with another owner's `caddygee-owner` label) |
| [CLI-03](findings/CLI-03-consumers-prune-empty-set.md) | Medium | `consumers sync --prune` with a mistyped `--file` or empty `--dir` deletes every managed key and secret | #11 | Fixed on release (`Sync` refuses `--prune` when no consumers files were found) |
| [CLI-05](findings/CLI-05-consumers-root-base-path-product-covers-all.md) | Medium | A proxy at base path `/` gets a product whose keys are accepted by every proxy on the gateway | #10, #11 | Fixed on release (products match the proxy base path exactly; empty and / base paths match nothing; project_wide covers a product's own project; admin API, consumers sync and migrate refuse or report root base paths) |
| [POL-04](findings/POL-04-assign-message-double-expansion.md) | Medium | `assign_message` expands `{flowvar.X}` values a second time, letting clients read arbitrary flow variables | master, fix/preflow-scope, #10, #11 | Fixed on release (assign_message substitutes placeholders in one pass; substituted values are never re-expanded) |
| [POL-05](findings/POL-05-non-string-flow-vars-invisible-to-conditions.md) | Medium | Boolean and numeric flow variables read as empty in conditions, so JWT-claim and JavaScript-flag guards fail open | master, fix/preflow-scope, #10, #11 | Fixed on release (FlowState.GetString formats booleans, numbers and JSON values as strings) |
| [POL-06](findings/POL-06-condition-evaluator-silently-misparses.md) | Medium | The `when` evaluator silently ignores `||`, `&&`, unknown operators and trailing tokens, and differs from Apigee on case and variables | master, fix/preflow-scope, #10, #11 | Fixed on release (same parser as TRN-06: C-style and/or, symbolic and word operators, case-sensitive =, := for case-insensitive, quoted literals kept by the Caddyfile parser, request.queryparam/uri/querystring and client.ip resolved) |
| [POL-10](findings/POL-10-quota-fails-open-under-contention.md) | Medium | Quota passes every request through when the Firestore transaction fails, and concurrent requests make it fail | master, fix/preflow-scope, #10, #11 | Fixed on release (an atomic increment replaces the transaction, the check is detached from client cancellation, and a failed check returns 503) |
| [POL-11](findings/POL-11-quota-counters-shared-across-proxies.md) | Medium | Quota counters are keyed only by identifier, so proxies and tenants share and exhaust each other's quotas | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (counters keyed by a hash of project, policy and identifier; collection not settable) |
| [POL-20](findings/POL-20-matchespath-polynomial-cpu.md) | Medium | `MatchesPath` with more than one `**` backtracks polynomially on long client paths | master, fix/preflow-scope, #10, #11 | Fixed on release (MatchesPath and Matches use a non-recursive greedy wildcard matcher, O(path x pattern)) |
| [SRV-04](findings/SRV-04-validation-errors-disclose-files-via-import.md) | Medium | Deploy validation errors echo Caddy's output, so `import` discloses server files and environment | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (fragment policy; admin API on a Unix socket) |
| [SRV-05](findings/SRV-05-apikey-admin-api-any-google-identity.md) | Medium | API key and debug-token admin endpoints accept any Google identity and are not scoped to a tenant | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (admin allowlist failing closed; records scoped to the caller's project; deploy server on 127.0.0.1 and 9090 no longer exposed) |
| [SRV-06](findings/SRV-06-conflicting-fragments-poison-bucket.md) | Medium | Fragments are only validated against one instance's view of the bucket, and cold start does not validate, so one bad fragment can block every deploy and crash new instances | master, fix/preflow-scope, #10, #11 | Fixed on release (deploys take a lock object in the bucket; cold start, sync, check and /deploy leave out stored fragments Caddy can't load; named matchers are scoped by the ownership handle blocks) |
| [SRV-14](findings/SRV-14-google-auth-token-leaves-audience-host.md) | Medium | A google_auth ID token can be returned to the client or sent to another host | release | Fixed on release (google_auth only binds its audience; the guarded transport adds the token for the audience host over verified https; audiences normalised by host and the gateway's own reserved) |
| [SUP-03](findings/SUP-03-outdated-deps-and-toolchain.md) | Medium | Reachable vulnerabilities in the Go toolchain and indirect deps, and no vulnerability scanning in CI | master, fix/preflow-scope, #10, #11 | Fixed on release (toolchain go1.26.12, Caddy 2.11.9 and patched modules; govulncheck blocks CI, with go-jose v3 justified in .github/govulncheck-exceptions) |
| [SUP-04](findings/SUP-04-release-workflow-supply-chain.md) | Medium | Release workflow gives write tokens to tag-pinned third-party actions and publishes unsigned mutable images | master (and every branch, which share the workflows) | Fixed on release (actions pinned by SHA with Dependabot; least-privilege permissions; provenance, SBOM and signed attestation; no latest tag) |
| [SUP-09](findings/SUP-09-release-not-gated-on-tests.md) | Medium | Release publishes images without waiting for CI tests, and overlapping releases can move `latest` backwards | master (and every branch, which share the workflows) | Fixed on release (release runs the CI workflow first, and releases are serialised) |
| [SYS-01](findings/SYS-01-api-keys-logged-in-access-log.md) | Medium | Access logs record every client's API key and debug token in plaintext | master, fix/preflow-scope, #10, #11 | Fixed on release (Caddy's access log replaced by a fixed slog-schema record with no headers or query string) |
| [TRN-05](findings/TRN-05-negated-conditions-mistranslated.md) | Medium | Negated path and method conditions are mistranslated: exclusions miss the base path, and positive and negated methods merge | master, fix/preflow-scope, #10, #11 | Fixed on release (negated paths carry the base path; positive and negated methods kept apart; JSON not-list appended) |
| [TRN-07](findings/TRN-07-policies-outside-proxy-request-flows-dropped.md) | Medium | TargetEndpoint flows, PreFlow/PostFlow response steps are dropped, and PostFlow request steps skip requests a flow handled | fix/preflow-scope (PostFlow behaviour); master and all branches (dropped steps) | Fixed on release (TargetEndpoint flows and all response steps are mapped in Apigee order, PostFlow runs on flow-matched requests, and inexpressible steps fail the transpile) |
| [TRN-08](findings/TRN-08-unmatched-requests-fall-through-to-other-proxies.md) | Medium | Requests a proxy doesn't route fall through to other tenants' routes, and a `/` base path becomes a gateway-wide catch-all | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (endpoint routes end in a 404; fragments wrapped per owner) |
| [TRN-12](findings/TRN-12-when-glob-match-superlinear.md) | Medium | `when` MatchesPath matching is super-linear in the request path, so one request can pin a CPU for seconds | master, fix/preflow-scope, #10, #11 | Fixed on release (Duplicate of POL-20, fixed with it) |
| [TRN-13](findings/TRN-13-base-path-wildcards-and-placeholders.md) | Medium | BasePath is emitted into Caddy `path` matchers unvalidated, so `*` and `{placeholders}` let one proxy match other tenants' paths | master, fix/preflow-scope, #10, #11 | Fixed on release (base paths limited to unreserved characters, so no wildcard or placeholder reaches a matcher) |
| [TRN-14](findings/TRN-14-and-of-same-variable-widened-to-or.md) | Medium | AND of two conditions on the same variable is emitted as OR, widening the flow | master, fix/preflow-scope, #10, #11 | Fixed on release (AND of one variable kept as AND, in a CEL expression when the fields can't hold it) |
| [TRN-15](findings/TRN-15-conditional-noroute-routerule-skipped.md) | Medium | A conditional NoRoute RouteRule is skipped, so its requests go to the next target | release | Fixed on release (RouteRules translate in order, first match wins; a matching NoRoute rule runs the ProxyEndpoint response steps and answers 200 without calling a backend) |
| [XC-01](findings/XC-01-inactive-developer-keys-still-valid.md) | Medium | Deactivating a developer doesn't revoke its apps' keys | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_api_key rejects keys whose developer document in the app's project is not active) |
| [AUTH-15](findings/AUTH-15-jwks-fetch-follows-redirects.md) | Low | The JWKS fetch follows redirects to any address, bypassing the deploy-time `jwks_uri` check | release | Fixed on release (the JWKS client refuses every redirect, and connects through the dial guard) |
| [SUP-02](findings/SUP-02-go-jose-jwk-cpu-dos.md) | Low | go-jose v4.1.5 (GO-2026-6810) lets an unauthenticated JWT burn CPU in verify_jwt | master, fix/preflow-scope, #10, #11 | Fixed on release (go-jose v4.1.9) |
| [SUP-11](findings/SUP-11-security-test-gates-pass-without-checking.md) | Low | Security-test CI gates pass without checking: a fixed Critical's regression test still skips, the fuzz matrix drifts, and the findings job ignores its own failure | release | Fixed on release (the skip mechanism is removed, the fuzz matrix is compared with the tree, the fuzz step checks each target exists, and workflow steps that pipe `go test` use `pipefail`) |
| [SYS-02](findings/SYS-02-unmatched-requests-return-200.md) | Low | Requests no route handles get `200 OK` with an empty body, so routing failures look like success | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (404 inside each fragment and for unowned paths) |
| [TRN-10](findings/TRN-10-duplicate-policy-names-overwrite.md) | Low | Two policy files with the same `name` silently replace each other, so a Step can run a different policy than the one reviewed | master, fix/preflow-scope, #10, #11 | Fixed on release (duplicate policy names fail the parse) |
| [TRN-11](findings/TRN-11-condition-parser-panics-on-unterminated-quote.md) | Low | An unterminated quote in a condition panics the transpiler | master, fix/preflow-scope, #10, #11 | Fixed on release (unterminated literals return an error; escapes in literals are unescaped) |

## Branch notes

`release` holds everything: master, the PreFlow fix, #10, #11, this review, its tests, and the fixes. A finding marked "Fixed on security/fixes" or "Fixed on release" is fixed on `release`.

## Tests

Every finding that can be tested in Go has a `TestSecurity_<ID>_*` test, and most areas also have fuzz targets. The tests for a finding enter the tree in the PR that fixes it, so everything in the tree passes in CI.

A new finding follows this process:
1. File it as a draft security advisory, with a test that reproduces it. The test fails against the current code.
2. Develop the fix privately.
3. The fix PR adds the test to the tree and publishes the finding file in [findings/](findings/).

`TestFindingReferencesArePublished` in `internal/securitytest` fails when any file in the repository names a finding that has no file in `findings/`. That keeps unfixed findings out of code, comments and docs. [docs/security-standards.md](../docs/security-standards.md) explains how to run the tests.

These can't be tested in Go, and need a deployed or manual check:
- SUP-09's GitHub settings, such as branch protection and environment approvals
