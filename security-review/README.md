# Security review

A full review of caddygee covering:
- the deploy server
- the transpiler
- the policy modules
- the CLI and consumers sync
- supply chain and CI
- how they work together as a shared gateway for several tenants

There have been two rounds:

| Round | Reviewed | Brief | Findings |
|---|---|---|---|
| 1 | master and PRs #10 and #11 | [BRIEF.md](BRIEF.md) records the scope, threat model and method | KNOWN-01 to 02, and each area's IDs up to AUTH-12, CLI-10, POL-20, SRV-10, SUP-09, SYS-07, TRN-15 and XC-01 |
| 2 | `release`, with the round 1 fixes | [BRIEF-2.md](BRIEF-2.md) adds re-checking every round 1 fix | AUTH-13 to 18, CLI-11 to 19, POL-21 to 29, SRV-11 to 22, SUP-10 to 14, SYS-08 to 13, TRN-16 to 26 |

Each issue has its own file in [findings/](findings/). `index.sh` rebuilds the counts and the table below from the finding files; run it after adding a finding or changing a status.

## Round 2 summary

Round 2 found that several round 1 fixes hold against the original attack but not against variations of it. Start with these:

| Theme | Findings |
|---|---|
| The fragment policy checks text and values the tenant chose, so other forms of the same thing get through: upstreams written as `tcp/…`, proxy and resolver options, health checks, DNS that changes after the deploy, and CEL `ph()` reads of env and files | SRV-11, SRV-13, SRV-14, SYS-11 |
| Path ownership doesn't match Caddy's routing: glob patterns, overwrites resetting an object's age, nested prefixes served in name order, and claims released by a policy rejection | SRV-12, SRV-15, SRV-21, SYS-09, TRN-18 |
| The transpiler and the runtime `when` evaluator disagree, or the transpiler drops content, so security steps are skipped on some requests | TRN-16, TRN-17, TRN-19, TRN-21, TRN-22, TRN-23 |
| Credentials still reach logs and tenant upstreams | POL-21, AUTH-13 |
| Availability: a crash from one tenant's script, and startup and deploys that grow with DNS latency or bucket size | POL-22, SRV-16, SRV-17, SYS-12 |

| Severity | Count |
|---|---|
| Critical | 4 |
| High | 21 |
| Medium | 53 |
| Low | 57 |
| Informational | 9 |

## Where to start

Most cross-tenant findings share one root cause, described in [SYS-04](findings/SYS-04-tenant-identity-stops-at-deploy.md). A tenant's identity is checked at `/deploy` and then used only as a GCS object name. Routes, Firestore data (keys, KVMs, quota counters), outbound identity tokens and logs are all shared across the gateway.

Fixing the findings one at a time won't close them. For example, allowlisting Caddy directives for SRV-01 still leaves `kvm collection`, `quota collection` and `service_callout audience` as ways to reach other tenants. The fix needs to:

1. **Stop accepting raw Caddyfile from tenants.** Accept the bundle, or a structured description of it, and generate the Caddyfile on the server, escaping every value (SRV-01, SRV-02, SRV-04, TRN-01).
2. **Carry the tenant into every route and module.** Base paths must be owned by one tenant. Firestore paths, quota keys, KVM names and token audiences must be scoped to the tenant (SYS-04, AUTH-01, POL-02, POL-03, POL-11, CLI-01, CLI-02).
3. **Fail closed.** Unsupported policies, conditions that can't be translated or evaluated, an empty allowlist, and unmatched requests must reject the request or fail the deploy (TRN-02, TRN-03, TRN-06, POL-06, SRV-03, SYS-02, TRN-08, POL-10).

## Findings

| ID | Severity | Title | Affects | Status |
|---|---|---|---|---|
| [KNOWN-01](findings/KNOWN-01-preflow-policies-never-run.md) | Critical | PreFlow policies never run, and would apply to every proxy if they did | master (fixed in the fix/preflow-scope working tree) | Fixed on security/fixes (from fix/preflow-scope); advisory GHSA-jwh6-crp5-pg6r |
| [SRV-01](findings/SRV-01-tenant-fragment-unrestricted-caddyfile.md) | Critical | Tenant fragments are unrestricted Caddyfile, exposing the admin API, secrets, files and the metadata server | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (fragment policy; admin API on a Unix socket) |
| [SRV-11](findings/SRV-11-upstream-policy-bypasses-reach-metadata-server.md) | Critical | The fragment upstream policy can be bypassed to reach the metadata server, loopback and the VPC | release | Open |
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
| [SRV-12](findings/SRV-12-glob-path-claims-hijack-other-tenants.md) | High | Glob characters in a path matcher take another tenant's paths past the ownership check | release | Open |
| [SRV-13](findings/SRV-13-cel-expression-reads-env-and-files.md) | High | CEL expression matchers read the gateway's environment variables and files | release | Open |
| [SRV-15](findings/SRV-15-path-ownership-follows-last-write.md) | High | Path ownership uses the object's last write time, so a tenant can take another tenant's paths | release | Open |
| [SRV-16](findings/SRV-16-policy-dns-lookups-stall-startup-and-sync.md) | High | DNS lookups in the fragment policy let one tenant stall every instance's startup and sync | release | Open |
| [SYS-06](findings/SYS-06-encoded-traversal-path-disagreement.md) | High | An encoded `..%2f` routes by the cleaned path while `verify_api_key` and `strip_prefix` use the raw one, so another proxy's key is accepted | master, fix/preflow-scope (key bypass); #10 only for routes whose `verify_api_key` has no `base_path` (see AUTH-02), and for the unstripped upstream path | Fixed on release (the gateway answers 400 to encoded slashes, backslashes, dots and dot or empty segments before any route runs) |
| [TRN-01](findings/TRN-01-caddyfile-injection-from-bundle-values.md) | High | Bundle XML values are written into the Caddyfile unescaped, so a bundle can add arbitrary directives and routes | master, fix/preflow-scope, #10, #11 | Fixed on release (every bundle value is quoted for the Caddyfile or the transpile fails naming the policy and field; `{$` refused; base paths, target URLs and header names validated) |
| [TRN-02](findings/TRN-02-unsupported-policies-silently-dropped.md) | High | Unsupported or unresolvable policies are emitted as comments, so auth policies silently become no-ops | master, fix/preflow-scope, #10, #11 | Fixed on release (unsupported policies, missing Step policies and duplicates fail the transpile; --skip-policy drops named non-security policies only) |
| [TRN-03](findings/TRN-03-untranslatable-flow-condition-matches-everything.md) | High | A flow condition that fails to translate, fully or partly, becomes a broader matcher and captures other flows' traffic | master, fix/preflow-scope, #10, #11 | Fixed on release (flow conditions translate exactly, using CEL expressions for OR, NOT and query parameters, or fail the transpile) |
| [TRN-04](findings/TRN-04-matchespath-glob-semantics.md) | High | MatchesPath globs are copied verbatim into Caddy `path`, where `/**` matches one segment and a trailing `/*` matches many | master, fix/preflow-scope, #10, #11 | Fixed on release (MatchesPath globs become anchored RE2 path_regexp with Apigee segment semantics) |
| [TRN-06](findings/TRN-06-when-evaluator-unknown-operators-truthy.md) | High | The `when` evaluator treats unknown operators, `&&` and `||` as a truthy variable test and ignores the rest of the expression | master, fix/preflow-scope, #10, #11 | Fixed on release (when parses conditions with a full Apigee grammar once at provision; a condition it can't parse fails provisioning, so the deploy is rejected) |
| [TRN-16](findings/TRN-16-condition-literal-escapes-rewritten.md) | High | The transpiler strips backslashes and collapses whitespace in condition literals, so `\d` and `\.` change meaning in flow matchers | release | Open |
| [TRN-19](findings/TRN-19-extractvariables-ignores-source.md) | High | ExtractVariables reads the client's request whatever `<Source>` or `<Variable name>` the policy names | release | Open |
| [AUTH-03](findings/AUTH-03-verifyjwt-dropped-claim-checks.md) | Medium | VerifyJWT `<Audience ref>`, `<Issuer ref>`, `<Subject>` and `<AdditionalClaims>` are silently dropped, leaving the policy more permissive than Apigee | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_jwt enforces ref Issuer and Audience, Subject and AdditionalClaims; any other VerifyJWT element or attribute fails the transpile) |
| [AUTH-04](findings/AUTH-04-api-key-negative-cache-unbounded.md) | Medium | Random API keys grow the verify_api_key cache without bound and each costs a Firestore read | master, fix/preflow-scope, #10, #11 | Fixed on release (API key, app, developer and product caches are LRU-bounded; not-found entries live 10s in their own smaller budget) |
| [AUTH-05](findings/AUTH-05-google-idtoken-empty-allowlist-open.md) | Medium | `verify_google_idtoken` with no allowed_emails accepts any Google account on the internet | master, fix/preflow-scope, #10, #11 | Fixed on release (allowed_emails is required by the transpiler and at provision; exact or anchored *@domain matching, case-insensitive) |
| [AUTH-11](findings/AUTH-11-gateway-audience-id-token-forwarded-upstream.md) | Medium | Callers' gateway-audience ID tokens are forwarded to tenant upstreams, which can replay them against /deploy and other proxies | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_google_idtoken removes the Authorization header after verifying it unless forward_token is set) |
| [AUTH-12](findings/AUTH-12-duplicate-authorization-headers-forwarded.md) | Medium | Only the first Authorization header is verified, but every Authorization header is forwarded upstream | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_jwt, verify_google_idtoken and verify_api_key reject a request carrying more than one credential value with 401) |
| [AUTH-13](findings/AUTH-13-gateway-audience-tokens-still-reach-tenants.md) | Medium | Callers' gateway-audience ID tokens still reach tenant code, because stripping them is up to the tenant (AUTH-11 bypass) | release | Open |
| [AUTH-14](findings/AUTH-14-idtoken-domain-allowlist-ignores-hd-and-email-verified.md) | Medium | `*@domain` allowlist entries ignore `hd`, and `email_verified` is never checked (AUTH-05 incomplete) | release | Open |
| [CLI-01](findings/CLI-01-consumers-prune-project-global.md) | Medium | `consumers sync --prune` deletes every other pipeline's apps, keys, secrets and products in the project | #11 | Fixed on release (prune only removes the owner project's documents) |
| [CLI-02](findings/CLI-02-consumers-name-collision-takeover.md) | Medium | Consumers file with a colliding folder name takes over another owner's key secret readers and product | #11 | Fixed on release (sync refuses a key secret without its `managed-by` label or with another owner's `caddygee-owner` label) |
| [CLI-03](findings/CLI-03-consumers-prune-empty-set.md) | Medium | `consumers sync --prune` with a mistyped `--file` or empty `--dir` deletes every managed key and secret | #11 | Fixed on release (`Sync` refuses `--prune` when no consumers files were found) |
| [CLI-05](findings/CLI-05-consumers-root-base-path-product-covers-all.md) | Medium | A proxy at base path `/` gets a product whose keys are accepted by every proxy on the gateway | #10, #11 | Fixed on release (products match the proxy base path exactly; empty and / base paths match nothing; project_wide covers a product's own project; admin API, consumers sync and migrate refuse or report root base paths) |
| [CLI-11](findings/CLI-11-consumers-owner-project-self-asserted.md) | Medium | `--owner-project` is self-asserted, so any sync caller mints keys that work on another project's routes | release | Open |
| [POL-04](findings/POL-04-assign-message-double-expansion.md) | Medium | `assign_message` expands `{flowvar.X}` values a second time, letting clients read arbitrary flow variables | master, fix/preflow-scope, #10, #11 | Fixed on release (assign_message substitutes placeholders in one pass; substituted values are never re-expanded) |
| [POL-05](findings/POL-05-non-string-flow-vars-invisible-to-conditions.md) | Medium | Boolean and numeric flow variables read as empty in conditions, so JWT-claim and JavaScript-flag guards fail open | master, fix/preflow-scope, #10, #11 | Fixed on release (FlowState.GetString formats booleans, numbers and JSON values as strings) |
| [POL-06](findings/POL-06-condition-evaluator-silently-misparses.md) | Medium | The `when` evaluator silently ignores `||`, `&&`, unknown operators and trailing tokens, and differs from Apigee on case and variables | master, fix/preflow-scope, #10, #11 | Fixed on release (same parser as TRN-06: C-style and/or, symbolic and word operators, case-sensitive =, := for case-insensitive, quoted literals kept by the Caddyfile parser, request.queryparam/uri/querystring and client.ip resolved) |
| [POL-08](findings/POL-08-js-callout-timeout-not-enforced.md) | Medium | `js_callout` timeout does not stop native operations, has no memory limit, and `timeout_ms` is uncapped | master, fix/preflow-scope, #10, #11 | Open |
| [POL-09](findings/POL-09-js-callout-globals-persist-across-requests.md) | Medium | `js_callout` reuses JavaScript runtimes, so script globals leak one request's data into another | master, fix/preflow-scope, #10, #11 | Open |
| [POL-10](findings/POL-10-quota-fails-open-under-contention.md) | Medium | Quota passes every request through when the Firestore transaction fails, and concurrent requests make it fail | master, fix/preflow-scope, #10, #11 | Fixed on release (an atomic increment replaces the transaction, the check is detached from client cancellation, and a failed check returns 503) |
| [POL-11](findings/POL-11-quota-counters-shared-across-proxies.md) | Medium | Quota counters are keyed only by identifier, so proxies and tenants share and exhaust each other's quotas | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (counters keyed by a hash of project, policy and identifier; collection not settable) |
| [POL-20](findings/POL-20-matchespath-polynomial-cpu.md) | Medium | `MatchesPath` with more than one `**` backtracks polynomially on long client paths | master, fix/preflow-scope, #10, #11 | Fixed on release (MatchesPath and Matches use a non-recursive greedy wildcard matcher, O(path x pattern)) |
| [POL-21](findings/POL-21-error-log-records-client-credentials.md) | Medium | Caddy's error log still records every client credential, and the access log `error` field records resolved callout URLs | release | Open |
| [POL-22](findings/POL-22-cyclic-js-value-crashes-gateway.md) | Medium | A JavaScript object with a cycle, stored as a flow variable, crashes the whole gateway process | release | Open |
| [POL-23](findings/POL-23-path-guard-misses-parameters-and-double-encoding.md) | Medium | `reject_ambiguous_path` passes `..;` path parameters, double-encoded `%25xx` and overlong UTF-8 | release | Open |
| [POL-27](findings/POL-27-quota-identifier-request-variables-global.md) | Medium | A quota identified by `client.ip` or a request header shares one counter between all clients | release | Open |
| [SRV-04](findings/SRV-04-validation-errors-disclose-files-via-import.md) | Medium | Deploy validation errors echo Caddy's output, so `import` discloses server files and environment | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (fragment policy; admin API on a Unix socket) |
| [SRV-05](findings/SRV-05-apikey-admin-api-any-google-identity.md) | Medium | API key and debug-token admin endpoints accept any Google identity and are not scoped to a tenant | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (admin allowlist failing closed; records scoped to the caller's project; deploy server on 127.0.0.1 and 9090 no longer exposed) |
| [SRV-06](findings/SRV-06-conflicting-fragments-poison-bucket.md) | Medium | Fragments are only validated against one instance's view of the bucket, and cold start does not validate, so one bad fragment can block every deploy and crash new instances | master, fix/preflow-scope, #10, #11 | Fixed on release (deploys take a lock object in the bucket; cold start, sync, check and /deploy leave out stored fragments Caddy can't load; named matchers are scoped by the ownership handle blocks) |
| [SRV-14](findings/SRV-14-google-auth-token-leaves-audience-host.md) | Medium | A google_auth ID token can be returned to the client or sent to another host | release | Open |
| [SRV-17](findings/SRV-17-deploy-path-resource-limits.md) | Medium | The deploy path has no concurrency limit, an unbounded policy cache, and caches transient failures as rejections | release | Open |
| [SRV-21](findings/SRV-21-nested-prefixes-across-fragments-served-in-name-order.md) | Medium | A project's fragments with nested prefixes are served in object-name order, so the more specific one can be skipped | release | Open |
| [SUP-03](findings/SUP-03-outdated-deps-and-toolchain.md) | Medium | Reachable vulnerabilities in the Go toolchain and indirect deps, and no vulnerability scanning in CI | master, fix/preflow-scope, #10, #11 | Fixed on release (toolchain go1.26.12, Caddy 2.11.9 and patched modules; govulncheck blocks CI, with go-jose v3 justified in .github/govulncheck-exceptions) |
| [SUP-04](findings/SUP-04-release-workflow-supply-chain.md) | Medium | Release workflow gives write tokens to tag-pinned third-party actions and publishes unsigned mutable images | master (and every branch, which share the workflows) | Fixed on release (actions pinned by SHA with Dependabot; least-privilege permissions; provenance, SBOM and signed attestation; no latest tag) |
| [SUP-09](findings/SUP-09-release-not-gated-on-tests.md) | Medium | Release publishes images without waiting for CI tests, and overlapping releases can move `latest` backwards | master (and every branch, which share the workflows) | Fixed on release (release runs the CI workflow first, and releases are serialised) |
| [SYS-01](findings/SYS-01-api-keys-logged-in-access-log.md) | Medium | Access logs record every client's API key and debug token in plaintext | master, fix/preflow-scope, #10, #11 | Fixed on release (Caddy's access log replaced by a fixed slog-schema record with no headers or query string) |
| [SYS-08](findings/SYS-08-error-log-records-request-credentials.md) | Medium | Caddy's error log still records every request header and the query string, so API keys and debug tokens are logged whenever a request ends in a 5xx | release | Duplicate of POL-21 (kept for its integration test) |
| [SYS-09](findings/SYS-09-policy-rejected-fragment-releases-claims.md) | Medium | A stored fragment the fragment policy now rejects gives up its paths and ID token audiences, so another project can take them | release | Open |
| [SYS-10](findings/SYS-10-legacy-developer-deactivation-ignored.md) | Medium | Deactivating a developer created before the release revokes nothing, because XC-01's check only counts developers with the app's project and migrate never sets one | release | Open |
| [SYS-11](findings/SYS-11-id-token-audiences-first-come.md) | Medium | ID token audiences are first come, first served and compared as URL strings, so a tenant can have the gateway mint its identity for another tenant's backend or for the gateway itself | release | Open |
| [SYS-13](findings/SYS-13-shared-browser-origin.md) | Medium | Every tenant is served from one browser origin, and tenant responses can set cookies for other tenants' paths and run script against their APIs | release | Open |
| [TRN-05](findings/TRN-05-negated-conditions-mistranslated.md) | Medium | Negated path and method conditions are mistranslated: exclusions miss the base path, and positive and negated methods merge | master, fix/preflow-scope, #10, #11 | Fixed on release (negated paths carry the base path; positive and negated methods kept apart; JSON not-list appended) |
| [TRN-07](findings/TRN-07-policies-outside-proxy-request-flows-dropped.md) | Medium | TargetEndpoint flows, PreFlow/PostFlow response steps are dropped, and PostFlow request steps skip requests a flow handled | fix/preflow-scope (PostFlow behaviour); master and all branches (dropped steps) | Fixed on release (TargetEndpoint flows and all response steps are mapped in Apigee order, PostFlow runs on flow-matched requests, and inexpressible steps fail the transpile) |
| [TRN-08](findings/TRN-08-unmatched-requests-fall-through-to-other-proxies.md) | Medium | Requests a proxy doesn't route fall through to other tenants' routes, and a `/` base path becomes a gateway-wide catch-all | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (endpoint routes end in a 404; fragments wrapped per owner) |
| [TRN-12](findings/TRN-12-when-glob-match-superlinear.md) | Medium | `when` MatchesPath matching is super-linear in the request path, so one request can pin a CPU for seconds | master, fix/preflow-scope, #10, #11 | Fixed on release (Duplicate of POL-20, fixed with it) |
| [TRN-13](findings/TRN-13-base-path-wildcards-and-placeholders.md) | Medium | BasePath is emitted into Caddy `path` matchers unvalidated, so `*` and `{placeholders}` let one proxy match other tenants' paths | master, fix/preflow-scope, #10, #11 | Fixed on release (base paths limited to unreserved characters, so no wildcard or placeholder reaches a matcher) |
| [TRN-14](findings/TRN-14-and-of-same-variable-widened-to-or.md) | Medium | AND of two conditions on the same variable is emitted as OR, widening the flow | master, fix/preflow-scope, #10, #11 | Fixed on release (AND of one variable kept as AND, in a CEL expression when the fields can't hold it) |
| [TRN-15](findings/TRN-15-conditional-noroute-routerule-skipped.md) | Medium | A conditional NoRoute RouteRule is skipped, so its requests go to the next target | release | Fixed on release (RouteRules translate in order, first match wins; a matching NoRoute rule runs the ProxyEndpoint response steps and answers 200 without calling a backend) |
| [TRN-17](findings/TRN-17-matchespath-double-star-differs-flow-vs-when.md) | Medium | MatchesPath `**` matches zero segments in `when` but not in flow matchers, so `/admin/**` flows skip `/admin` | release | Open |
| [TRN-18](findings/TRN-18-nested-base-paths-routed-by-file-order.md) | Medium | ProxyEndpoints with nested base paths are routed in file-name order, so `/orders` can take `/orders/admin` traffic | release | Open |
| [TRN-20](findings/TRN-20-quota-timeunit-week-month-as-seconds.md) | Medium | Quota `TimeUnit` week, month and second become a window of `Interval` seconds, and `countRef` is ignored | release | Open |
| [TRN-21](findings/TRN-21-unmodelled-policy-content-dropped.md) | Medium | Policy elements and fault-rule steps the gateway doesn't model are dropped without an error | release | Open |
| [TRN-22](findings/TRN-22-method-case-skips-method-flows.md) | Medium | Requests with a lower- or mixed-case method skip `request.verb` flows and steps and reach the upstream | release | Open |
| [TRN-23](findings/TRN-23-endpoint-without-routerule-proxied.md) | Medium | A ProxyEndpoint with no RouteRule is proxied to the bundle's first TargetEndpoint | release | Open |
| [XC-01](findings/XC-01-inactive-developer-keys-still-valid.md) | Medium | Deactivating a developer doesn't revoke its apps' keys | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_api_key rejects keys whose developer document in the app's project is not active) |
| [AUTH-06](findings/AUTH-06-jwks-fetch-lock-and-failure.md) | Low | JWKS refresh blocks every request under one lock, has no stale fallback, and doesn't check status or size | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-07](findings/AUTH-07-jwt-exp-not-required.md) | Low | verify_jwt accepts tokens with no `exp`, or with a non-numeric `exp` or `nbf` | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-08](findings/AUTH-08-bypass-idtoken-env-in-prod-binary.md) | Low | `CADDYGEE_BYPASS_IDTOKEN=1` switches off Google ID token verification in the production binary | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-09](findings/AUTH-09-auth-directive-unknown-subdirectives-ignored.md) | Low | `verify_jwt`, `verify_google_idtoken` and `google_auth` silently ignore unknown subdirectives | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-10](findings/AUTH-10-api-key-revocation-delay.md) | Low | Revoked keys, apps and product changes keep working for up to 5 minutes on each instance | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-15](findings/AUTH-15-jwks-fetch-follows-redirects.md) | Low | The JWKS fetch follows redirects to any address, bypassing the deploy-time `jwks_uri` check | release | Open |
| [AUTH-16](findings/AUTH-16-unknown-key-cache-budget-per-policy.md) | Low | The unknown-API-key cache budget is per `verify_api_key` policy, so memory any client can fill grows with the number of policies | release | Open |
| [AUTH-17](findings/AUTH-17-developer-ids-global-across-projects.md) | Low | Developer IDs are global, so a project can't register or deactivate a developer another project registered first (XC-01 gap) | release | Open |
| [AUTH-18](findings/AUTH-18-product-quota-week-month-as-seconds.md) | Low | Product quotas per week or month are published to flow variables as a window of seconds | release | Open |
| [CLI-04](findings/CLI-04-consumers-orphan-key-after-partial-rotation.md) | Low | A rotation that fails after storing the new key leaves an enabled key that later rotations never revoke | #11 | Open |
| [CLI-06](findings/CLI-06-transpile-jsc-resource-path-traversal.md) | Low | `transpile` reads any file on the build host through `jsc://../` or a symlink and embeds it in the fragment | master, fix/preflow-scope, #10, #11 | Open |
| [CLI-07](findings/CLI-07-consumers-readers-validation-broad.md) | Low | Readers validation accepts public and wildcard principal sets | #11 | Open |
| [CLI-08](findings/CLI-08-consumers-docs-iam-overbroad.md) | Low | Recommended IAM for `consumers sync` is broader than needed and the condition may not cover create | #11 | Open |
| [CLI-10](findings/CLI-10-consumers-trusts-secret-and-key-fields.md) | Low | `consumers sync` deletes and re-points whatever secret and key a managed app document names | #11 | Open |
| [CLI-12](findings/CLI-12-consumers-reader-removal-keeps-key.md) | Low | Removing a reader leaves them a working key | release | Open |
| [CLI-13](findings/CLI-13-consumers-foreign-bindings-kept.md) | Low | Sync adds keys to secrets whose other IAM bindings still grant access, and never reports them | release | Open |
| [CLI-14](findings/CLI-14-consumers-projectless-product-claimed.md) | Low | Sync lets any owner claim a product with no project, and migrate then gives it that product's legacy apps | release | Open |
| [CLI-15](findings/CLI-15-consumers-symlinked-folder-pruned.md) | Low | `consumers` skips a symlinked proxy folder silently, so `--prune` deletes its keys | release | Open |
| [CLI-16](findings/CLI-16-deploy-prune-after-failed-deploy.md) | Low | `deploy --prune` removes stored fragments even when a deploy in the same run failed | release | Open |
| [CLI-19](findings/CLI-19-consumers-apps-under-refused-product.md) | Low | Sync creates apps and secrets under a product it refused, taking those names from the product's owner | release | Open |
| [POL-07](findings/POL-07-when-inner-config-dropped.md) | Low | The `when` Caddyfile parser drops inner handler settings, so a conditional CORS policy becomes `Access-Control-Allow-Origin: *` | master, fix/preflow-scope, #10, #11 | Open |
| [POL-12](findings/POL-12-callout-url-substitution-unescaped.md) | Low | `service_callout` inserts flow variables into the URL unescaped, so client data can rewrite the callout path and query | master, fix/preflow-scope, #10, #11 | Open |
| [POL-13](findings/POL-13-unbounded-buffers-and-maps.md) | Low | Callout responses, response-phase bodies and in-memory quota buckets have no size bounds | master, fix/preflow-scope, #10, #11 | Open |
| [POL-14](findings/POL-14-spike-arrest-per-instance-and-reset-on-deploy.md) | Low | Spike arrest and in-memory quota are per instance and reset on every deploy by any tenant | master, fix/preflow-scope, #10, #11 | Open |
| [POL-15](findings/POL-15-debug-tokens-never-expire.md) | Low | Debug tokens never expire, work on every tenant's proxies, are accepted in the query string, and revocation fails open | master, fix/preflow-scope, #10, #11 | Open |
| [POL-16](findings/POL-16-cors-hardening.md) | Low | CORS omits `Vary: Origin`, defaults to `*`, and answers every OPTIONS request without reaching the backend | master, fix/preflow-scope, #10, #11 | Open |
| [POL-18](findings/POL-18-callout-follows-redirects.md) | Low | `service_callout` follows redirects to any host, so a redirecting callout target reaches internal services | master, fix/preflow-scope, #10, #11 | Open |
| [POL-19](findings/POL-19-debug-token-forwarded-upstream.md) | Low | Debug tokens are forwarded to tenant backends, which can reuse them on every proxy | master, fix/preflow-scope, #10, #11 | Open |
| [POL-24](findings/POL-24-unicode-case-folding-breaks-pathsuffix.md) | Low | Unicode case folding routes a path to a proxy whose base path flow_state then can't remove | release | Open |
| [POL-25](findings/POL-25-ordered-comparison-string-fallback.md) | Low | Ordered comparisons fall back to string order, so ` 5000` or `0x1388` pass a `> 100` guard | release | Open |
| [POL-26](findings/POL-26-unset-builtin-variables-read-empty.md) | Low | Conditions on Apigee built-in variables the gateway never sets, such as `message.*`, evaluate as empty | release | Open |
| [POL-28](findings/POL-28-client-ip-left-most-forwarded-for.md) | Low | `client.ip` is the left-most `X-Forwarded-For` value, which the client chooses | release | Open |
| [POL-29](findings/POL-29-extract-vars-path-pattern-full-path.md) | Low | `extract_vars` path patterns match the full request path in PreFlow, not `proxy.pathsuffix` | release | Open |
| [SRV-07](findings/SRV-07-id-token-checks-and-bypass-toggle.md) | Low | ID token checks are weaker than documented, and the auth bypass toggle has no production guard | master, fix/preflow-scope, #10, #11 | Open |
| [SRV-08](findings/SRV-08-deploy-server-request-limits.md) | Low | Deploy server has no HTTP timeouts, truncates large fragments silently, and holds a global lock across slow work | master, fix/preflow-scope, #10, #11 | Open |
| [SRV-18](findings/SRV-18-admin-api-global-ids-across-projects.md) | Low | Admin API developer and product IDs are global, so tenants can squat and probe each other's, and apps can use another project's developer | release | Open |
| [SRV-19](findings/SRV-19-ownership-check-fails-open-on-read-error.md) | Low | The admin API's ownership check treats a Firestore read error as "no other owner" | release | Open |
| [SUP-02](findings/SUP-02-go-jose-jwk-cpu-dos.md) | Low | go-jose v4.1.5 (GO-2026-6810) lets an unauthenticated JWT burn CPU in verify_jwt | master, fix/preflow-scope, #10, #11 | Fixed on release (go-jose v4.1.9) |
| [SUP-05](findings/SUP-05-eol-unpinned-base-images.md) | Low | Runtime image is based on end-of-life Alpine 3.21, and no base image is pinned by digest | master, fix/preflow-scope, #10, #11 | Open |
| [SUP-06](findings/SUP-06-container-runtime-hardening.md) | Low | Container runtime hardening gaps: no supervision of caddygee-server, shared uid, deploy port on all interfaces, extra tools | master, fix/preflow-scope, #10, #11 | Open |
| [SUP-07](findings/SUP-07-cloudbuild-env-wipe-default-sa.md) | Low | cloudbuild.yaml deploy wipes the service's security env vars and runs as the default Cloud Build account | master, fix/preflow-scope, #10, #11 | Open |
| [SUP-10](findings/SUP-10-govulncheck-exceptions-not-module-scoped.md) | Low | govulncheck exceptions for go-jose v3 also silence the same advisories in go-jose v4, so SUP-02 can come back with CI green | release | Open |
| [SUP-11](findings/SUP-11-security-test-gates-pass-without-checking.md) | Low | Security-test CI gates pass without checking: a fixed Critical's regression test still skips, the fuzz matrix drifts, and the findings job ignores its own failure | release | Open |
| [SUP-12](findings/SUP-12-release-build-inputs-float-outside-sup05.md) | Low | Release build inputs outside SUP-05's scope still float, and the published image is a fresh rebuild rather than the one CI tested | release | Open |
| [SUP-13](findings/SUP-13-cloudbuild-ungated-release-path.md) | Low | cloudbuild.yaml is a second build-and-deploy path that skips every gate SUP-04 and SUP-09 added to the release workflow | release | Open |
| [SUP-14](findings/SUP-14-floating-tags-and-loose-attestation-check.md) | Low | Released images keep floating `0` and `0.x` tags, and the documented attestation check accepts any workflow in the owner's account | release | Open |
| [SYS-02](findings/SYS-02-unmatched-requests-return-200.md) | Low | Requests no route handles get `200 OK` with an empty body, so routing failures look like success | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (404 inside each fragment and for unowned paths) |
| [SYS-03](findings/SYS-03-no-audit-trail-for-deploys-and-auth-failures.md) | Low | Deploys, config loads and auth failures leave no attributable audit trail | master, fix/preflow-scope, #10, #11 | Open |
| [SYS-05](findings/SYS-05-cl-te-connection-kept-open.md) | Low | Requests with both Content-Length and Transfer-Encoding keep the connection open, so trailing bytes run as a second request | master, fix/preflow-scope, #10, #11 | Open |
| [SYS-07](findings/SYS-07-debug-token-forwarded-to-upstreams.md) | Low | Debug tokens are forwarded to every tenant's upstream | master, fix/preflow-scope, #10, #11 | Duplicate of POL-19 (kept for its test) |
| [SYS-12](findings/SYS-12-mergeloadable-outlives-deploy-lock.md) | Low | One stale fragment makes every deploy and sync validate the config once per stored fragment, under a deploy lock that expires after two minutes | release | Open |
| [TRN-09](findings/TRN-09-when-parser-drops-cors-and-kvm-config.md) | Low | `when` re-parses inner policies with its own parser and drops CORS and KVM config, so a conditional CORS step allows any origin | master, fix/preflow-scope, #10, #11 | Open |
| [TRN-10](findings/TRN-10-duplicate-policy-names-overwrite.md) | Low | Two policy files with the same `name` silently replace each other, so a Step can run a different policy than the one reviewed | master, fix/preflow-scope, #10, #11 | Fixed on release (duplicate policy names fail the parse) |
| [TRN-11](findings/TRN-11-condition-parser-panics-on-unterminated-quote.md) | Low | An unterminated quote in a condition panics the transpiler | master, fix/preflow-scope, #10, #11 | Fixed on release (unterminated literals return an error; escapes in literals are unescaped) |
| [TRN-24](findings/TRN-24-skip-policy-security-types-incomplete.md) | Low | `--skip-policy` lets Python `Script`, `Ldap`, `ExternalCallout`, `GraphQL` and other check policies be dropped | release | Open |
| [TRN-25](findings/TRN-25-header-condition-semantics-differ.md) | Low | Header conditions read `.values.count` suffixes as header names, and flows and `when` disagree on repeated and empty headers | release | Open |
| [TRN-26](findings/TRN-26-unrouted-flow-falls-into-later-flows.md) | Low | A flow whose RouteRules select no target falls through into later flows, which then run their steps and can route it | release | Open |
| [CLI-09](findings/CLI-09-consumers-iam-policy-v1-conditions.md) | Informational | Secret IAM read-modify-write uses policy version 1, so conditional bindings are not handled as the code assumes | #11 | Open |
| [CLI-17](findings/CLI-17-deploy-insecure-any-host.md) | Informational | `deploy --insecure` sends the ID token in clear text to any host, not just loopback | release | Open |
| [CLI-18](findings/CLI-18-consumers-file-ambiguous-yaml.md) | Informational | Consumers files ignore later YAML documents, read `enabled: null` as enabled, and accept control characters in readers | release | Open |
| [POL-17](findings/POL-17-js-lib-dir-arbitrary-path.md) | Informational | `js_callout lib_dir` loads JavaScript from any directory on the gateway, and library errors are ignored | master, fix/preflow-scope, #10, #11 | Open |
| [SRV-09](findings/SRV-09-startup-and-process-supervision.md) | Informational | Startup reads a non-atomically written Caddyfile, and caddygee-server is not supervised after Caddy starts | master, fix/preflow-scope, #10, #11 | Open |
| [SRV-20](findings/SRV-20-conflict-errors-disclose-other-projects-paths.md) | Informational | /deploy conflict errors name other projects' path claims | release | Open |
| [SRV-22](findings/SRV-22-reserved-matcher-prefix-refuses-valid-base-paths.md) | Informational | Fragments for a base path starting with /caddygee-owner are refused | release | Open |
| [SUP-08](findings/SUP-08-dev-credential-exposure.md) | Informational | Local dev targets copy the whole gcloud config and untracked credential files into containers | master, fix/preflow-scope, #10, #11 | Open |
| [SYS-04](findings/SYS-04-tenant-identity-stops-at-deploy.md) | Informational | Tenant identity stops at `/deploy`; routing, Firestore data, outbound identity and logs are all gateway-global | master, fix/preflow-scope, #10, #11 | Open |

## Branch notes

`release` holds everything: master, the PreFlow fix, #10, #11, this review, its tests, and the fixes. A finding marked "Fixed on security/fixes" or "Fixed on release" is fixed on `release`.

## Tests

Every finding that can be tested in Go has a `TestSecurity_<ID>_*` test, and most areas also have fuzz targets. Tests for open findings call `securitytest.Open` and skip, so CI stays green. Run them with `CADDYGEE_SECURITY_RUN_OPEN=1` to see what is still vulnerable, and remove the call in the change that fixes the finding. [docs/security-standards.md](../docs/security-standards.md) explains how to run them.

Every test is in the tree on the `release` branch, which merges the PreFlow fix, #10 and #11.

These can't be tested in Go, and need a deployed or manual check:
- CLI-08 (IAM recommendations in the docs)
- SRV-07's GCP service-agent namespace
- SUP-07 and SUP-09's GitHub and GCP settings
- the Cloud Run front end's handling of SYS-05 and `trusted_proxies`
