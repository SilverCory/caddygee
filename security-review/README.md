# Security review

A full review of caddygee covering:
- the deploy server
- the transpiler
- the policy modules
- the CLI and consumers sync
- supply chain and CI
- how they work together as a shared gateway for several tenants

[BRIEF.md](BRIEF.md) records the scope, threat model and method. Each issue has its own file in [findings/](findings/).

| Severity | Count |
|---|---|
| Critical | 3 |
| High | 15 |
| Medium | 31 |
| Low | 31 |
| Informational | 5 |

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
| [SYS-06](findings/SYS-06-encoded-traversal-path-disagreement.md) | High | An encoded `..%2f` routes by the cleaned path while `verify_api_key` and `strip_prefix` use the raw one, so another proxy's key is accepted | master, fix/preflow-scope (key bypass); #10 only for routes whose `verify_api_key` has no `base_path` (see AUTH-02), and for the unstripped upstream path | Fixed on release (the gateway answers 400 to encoded slashes, backslashes, dots and dot or empty segments before any route runs) |
| [TRN-01](findings/TRN-01-caddyfile-injection-from-bundle-values.md) | High | Bundle XML values are written into the Caddyfile unescaped, so a bundle can add arbitrary directives and routes | master, fix/preflow-scope, #10, #11 | Fixed on release (every bundle value is quoted for the Caddyfile or the transpile fails naming the policy and field; `{$` refused; base paths, target URLs and header names validated) |
| [TRN-02](findings/TRN-02-unsupported-policies-silently-dropped.md) | High | Unsupported or unresolvable policies are emitted as comments, so auth policies silently become no-ops | master, fix/preflow-scope, #10, #11 | Fixed on release (unsupported policies, missing Step policies and duplicates fail the transpile; --skip-policy drops named non-security policies only) |
| [TRN-03](findings/TRN-03-untranslatable-flow-condition-matches-everything.md) | High | A flow condition that fails to translate, fully or partly, becomes a broader matcher and captures other flows' traffic | master, fix/preflow-scope, #10, #11 | Fixed on release (flow conditions translate exactly, using CEL expressions for OR, NOT and query parameters, or fail the transpile) |
| [TRN-04](findings/TRN-04-matchespath-glob-semantics.md) | High | MatchesPath globs are copied verbatim into Caddy `path`, where `/**` matches one segment and a trailing `/*` matches many | master, fix/preflow-scope, #10, #11 | Fixed on release (MatchesPath globs become anchored RE2 path_regexp with Apigee segment semantics) |
| [TRN-06](findings/TRN-06-when-evaluator-unknown-operators-truthy.md) | High | The `when` evaluator treats unknown operators, `&&` and `||` as a truthy variable test and ignores the rest of the expression | master, fix/preflow-scope, #10, #11 | Fixed on release (when parses conditions with a full Apigee grammar once at provision; a condition it can't parse fails provisioning, so the deploy is rejected) |
| [AUTH-03](findings/AUTH-03-verifyjwt-dropped-claim-checks.md) | Medium | VerifyJWT `<Audience ref>`, `<Issuer ref>`, `<Subject>` and `<AdditionalClaims>` are silently dropped, leaving the policy more permissive than Apigee | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_jwt enforces ref Issuer and Audience, Subject and AdditionalClaims; any other VerifyJWT element or attribute fails the transpile) |
| [AUTH-04](findings/AUTH-04-api-key-negative-cache-unbounded.md) | Medium | Random API keys grow the verify_api_key cache without bound and each costs a Firestore read | master, fix/preflow-scope, #10, #11 | Fixed on release (API key, app, developer and product caches are LRU-bounded; not-found entries live 10s in their own smaller budget) |
| [AUTH-05](findings/AUTH-05-google-idtoken-empty-allowlist-open.md) | Medium | `verify_google_idtoken` with no allowed_emails accepts any Google account on the internet | master, fix/preflow-scope, #10, #11 | Fixed on release (allowed_emails is required by the transpiler and at provision; exact or anchored *@domain matching, case-insensitive) |
| [AUTH-11](findings/AUTH-11-gateway-audience-id-token-forwarded-upstream.md) | Medium | Callers' gateway-audience ID tokens are forwarded to tenant upstreams, which can replay them against /deploy and other proxies | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_google_idtoken removes the Authorization header after verifying it unless forward_token is set) |
| [AUTH-12](findings/AUTH-12-duplicate-authorization-headers-forwarded.md) | Medium | Only the first Authorization header is verified, but every Authorization header is forwarded upstream | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_jwt, verify_google_idtoken and verify_api_key reject a request carrying more than one credential value with 401) |
| [CLI-01](findings/CLI-01-consumers-prune-project-global.md) | Medium | `consumers sync --prune` deletes every other pipeline's apps, keys, secrets and products in the project | #11 | Fixed on release (prune only removes the owner project's documents) |
| [CLI-02](findings/CLI-02-consumers-name-collision-takeover.md) | Medium | Consumers file with a colliding folder name takes over another owner's key secret readers and product | #11 | Open |
| [CLI-03](findings/CLI-03-consumers-prune-empty-set.md) | Medium | `consumers sync --prune` with a mistyped `--file` or empty `--dir` deletes every managed key and secret | #11 | Open |
| [CLI-05](findings/CLI-05-consumers-root-base-path-product-covers-all.md) | Medium | A proxy at base path `/` gets a product whose keys are accepted by every proxy on the gateway | #10, #11 | Open |
| [POL-04](findings/POL-04-assign-message-double-expansion.md) | Medium | `assign_message` expands `{flowvar.X}` values a second time, letting clients read arbitrary flow variables | master, fix/preflow-scope, #10, #11 | Open |
| [POL-05](findings/POL-05-non-string-flow-vars-invisible-to-conditions.md) | Medium | Boolean and numeric flow variables read as empty in conditions, so JWT-claim and JavaScript-flag guards fail open | master, fix/preflow-scope, #10, #11 | Fixed on release (FlowState.GetString formats booleans, numbers and JSON values as strings) |
| [POL-06](findings/POL-06-condition-evaluator-silently-misparses.md) | Medium | The `when` evaluator silently ignores `||`, `&&`, unknown operators and trailing tokens, and differs from Apigee on case and variables | master, fix/preflow-scope, #10, #11 | Fixed on release (same parser as TRN-06: C-style and/or, symbolic and word operators, case-sensitive =, := for case-insensitive, quoted literals kept by the Caddyfile parser, request.queryparam/uri/querystring and client.ip resolved) |
| [POL-08](findings/POL-08-js-callout-timeout-not-enforced.md) | Medium | `js_callout` timeout does not stop native operations, has no memory limit, and `timeout_ms` is uncapped | master, fix/preflow-scope, #10, #11 | Open |
| [POL-09](findings/POL-09-js-callout-globals-persist-across-requests.md) | Medium | `js_callout` reuses JavaScript runtimes, so script globals leak one request's data into another | master, fix/preflow-scope, #10, #11 | Open |
| [POL-10](findings/POL-10-quota-fails-open-under-contention.md) | Medium | Quota passes every request through when the Firestore transaction fails, and concurrent requests make it fail | master, fix/preflow-scope, #10, #11 | Open |
| [POL-11](findings/POL-11-quota-counters-shared-across-proxies.md) | Medium | Quota counters are keyed only by identifier, so proxies and tenants share and exhaust each other's quotas | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (counters keyed by a hash of project, policy and identifier; collection not settable) |
| [POL-20](findings/POL-20-matchespath-polynomial-cpu.md) | Medium | `MatchesPath` with more than one `**` backtracks polynomially on long client paths | master, fix/preflow-scope, #10, #11 | Fixed on release (MatchesPath and Matches use a non-recursive greedy wildcard matcher, O(path x pattern)) |
| [SRV-04](findings/SRV-04-validation-errors-disclose-files-via-import.md) | Medium | Deploy validation errors echo Caddy's output, so `import` discloses server files and environment | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (fragment policy; admin API on a Unix socket) |
| [SRV-05](findings/SRV-05-apikey-admin-api-any-google-identity.md) | Medium | API key and debug-token admin endpoints accept any Google identity and are not scoped to a tenant | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (admin allowlist failing closed; records scoped to the caller's project; deploy server on 127.0.0.1 and 9090 no longer exposed) |
| [SRV-06](findings/SRV-06-conflicting-fragments-poison-bucket.md) | Medium | Fragments are only validated against one instance's view of the bucket, and cold start does not validate, so one bad fragment can block every deploy and crash new instances | master, fix/preflow-scope, #10, #11 | Open |
| [SUP-03](findings/SUP-03-outdated-deps-and-toolchain.md) | Medium | Reachable vulnerabilities in the Go toolchain and indirect deps, and no vulnerability scanning in CI | master, fix/preflow-scope, #10, #11 | Fixed on release (toolchain go1.26.12, Caddy 2.11.9 and patched modules; govulncheck blocks CI, with go-jose v3 justified in .github/govulncheck-exceptions) |
| [SUP-04](findings/SUP-04-release-workflow-supply-chain.md) | Medium | Release workflow gives write tokens to tag-pinned third-party actions and publishes unsigned mutable images | master (and every branch, which share the workflows) | Fixed on release (actions pinned by SHA with Dependabot; least-privilege permissions; provenance, SBOM and signed attestation; no latest tag) |
| [SUP-09](findings/SUP-09-release-not-gated-on-tests.md) | Medium | Release publishes images without waiting for CI tests, and overlapping releases can move `latest` backwards | master (and every branch, which share the workflows) | Fixed on release (release runs the CI workflow first, and releases are serialised) |
| [SYS-01](findings/SYS-01-api-keys-logged-in-access-log.md) | Medium | Access logs record every client's API key and debug token in plaintext | master, fix/preflow-scope, #10, #11 | Fixed on release (Caddy's access log replaced by a fixed slog-schema record with no headers or query string) |
| [TRN-05](findings/TRN-05-negated-conditions-mistranslated.md) | Medium | Negated path and method conditions are mistranslated: exclusions miss the base path, and positive and negated methods merge | master, fix/preflow-scope, #10, #11 | Fixed on release (negated paths carry the base path; positive and negated methods kept apart; JSON not-list appended) |
| [TRN-07](findings/TRN-07-policies-outside-proxy-request-flows-dropped.md) | Medium | TargetEndpoint flows, PreFlow/PostFlow response steps are dropped, and PostFlow request steps skip requests a flow handled | fix/preflow-scope (PostFlow behaviour); master and all branches (dropped steps) | Open |
| [TRN-08](findings/TRN-08-unmatched-requests-fall-through-to-other-proxies.md) | Medium | Requests a proxy doesn't route fall through to other tenants' routes, and a `/` base path becomes a gateway-wide catch-all | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (endpoint routes end in a 404; fragments wrapped per owner) |
| [TRN-12](findings/TRN-12-when-glob-match-superlinear.md) | Medium | `when` MatchesPath matching is super-linear in the request path, so one request can pin a CPU for seconds | master, fix/preflow-scope, #10, #11 | Fixed on release (Duplicate of POL-20, fixed with it) |
| [TRN-13](findings/TRN-13-base-path-wildcards-and-placeholders.md) | Medium | BasePath is emitted into Caddy `path` matchers unvalidated, so `*` and `{placeholders}` let one proxy match other tenants' paths | master, fix/preflow-scope, #10, #11 | Fixed on release (base paths limited to unreserved characters, so no wildcard or placeholder reaches a matcher) |
| [TRN-14](findings/TRN-14-and-of-same-variable-widened-to-or.md) | Medium | AND of two conditions on the same variable is emitted as OR, widening the flow | master, fix/preflow-scope, #10, #11 | Fixed on release (AND of one variable kept as AND, in a CEL expression when the fields can't hold it) |
| [XC-01](findings/XC-01-inactive-developer-keys-still-valid.md) | Medium | Deactivating a developer doesn't revoke its apps' keys | master, fix/preflow-scope, #10, #11 | Fixed on release (verify_api_key rejects keys whose developer document in the app's project is not active) |
| [AUTH-06](findings/AUTH-06-jwks-fetch-lock-and-failure.md) | Low | JWKS refresh blocks every request under one lock, has no stale fallback, and doesn't check status or size | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-07](findings/AUTH-07-jwt-exp-not-required.md) | Low | verify_jwt accepts tokens with no `exp`, or with a non-numeric `exp` or `nbf` | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-08](findings/AUTH-08-bypass-idtoken-env-in-prod-binary.md) | Low | `CADDYGEE_BYPASS_IDTOKEN=1` switches off Google ID token verification in the production binary | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-09](findings/AUTH-09-auth-directive-unknown-subdirectives-ignored.md) | Low | `verify_jwt`, `verify_google_idtoken` and `google_auth` silently ignore unknown subdirectives | master, fix/preflow-scope, #10, #11 | Open |
| [AUTH-10](findings/AUTH-10-api-key-revocation-delay.md) | Low | Revoked keys, apps and product changes keep working for up to 5 minutes on each instance | master, fix/preflow-scope, #10, #11 | Open |
| [CLI-04](findings/CLI-04-consumers-orphan-key-after-partial-rotation.md) | Low | A rotation that fails after storing the new key leaves an enabled key that later rotations never revoke | #11 | Open |
| [CLI-06](findings/CLI-06-transpile-jsc-resource-path-traversal.md) | Low | `transpile` reads any file on the build host through `jsc://../` or a symlink and embeds it in the fragment | master, fix/preflow-scope, #10, #11 | Open |
| [CLI-07](findings/CLI-07-consumers-readers-validation-broad.md) | Low | Readers validation accepts public and wildcard principal sets | #11 | Open |
| [CLI-08](findings/CLI-08-consumers-docs-iam-overbroad.md) | Low | Recommended IAM for `consumers sync` is broader than needed and the condition may not cover create | #11 | Open |
| [CLI-10](findings/CLI-10-consumers-trusts-secret-and-key-fields.md) | Low | `consumers sync` deletes and re-points whatever secret and key a managed app document names | #11 | Open |
| [POL-07](findings/POL-07-when-inner-config-dropped.md) | Low | The `when` Caddyfile parser drops inner handler settings, so a conditional CORS policy becomes `Access-Control-Allow-Origin: *` | master, fix/preflow-scope, #10, #11 | Open |
| [POL-12](findings/POL-12-callout-url-substitution-unescaped.md) | Low | `service_callout` inserts flow variables into the URL unescaped, so client data can rewrite the callout path and query | master, fix/preflow-scope, #10, #11 | Open |
| [POL-13](findings/POL-13-unbounded-buffers-and-maps.md) | Low | Callout responses, response-phase bodies and in-memory quota buckets have no size bounds | master, fix/preflow-scope, #10, #11 | Open |
| [POL-14](findings/POL-14-spike-arrest-per-instance-and-reset-on-deploy.md) | Low | Spike arrest and in-memory quota are per instance and reset on every deploy by any tenant | master, fix/preflow-scope, #10, #11 | Open |
| [POL-15](findings/POL-15-debug-tokens-never-expire.md) | Low | Debug tokens never expire, work on every tenant's proxies, are accepted in the query string, and revocation fails open | master, fix/preflow-scope, #10, #11 | Open |
| [POL-16](findings/POL-16-cors-hardening.md) | Low | CORS omits `Vary: Origin`, defaults to `*`, and answers every OPTIONS request without reaching the backend | master, fix/preflow-scope, #10, #11 | Open |
| [POL-18](findings/POL-18-callout-follows-redirects.md) | Low | `service_callout` follows redirects to any host, so a redirecting callout target reaches internal services | master, fix/preflow-scope, #10, #11 | Open |
| [POL-19](findings/POL-19-debug-token-forwarded-upstream.md) | Low | Debug tokens are forwarded to tenant backends, which can reuse them on every proxy | master, fix/preflow-scope, #10, #11 | Open |
| [SRV-07](findings/SRV-07-id-token-checks-and-bypass-toggle.md) | Low | ID token checks are weaker than documented, and the auth bypass toggle has no production guard | master, fix/preflow-scope, #10, #11 | Open |
| [SRV-08](findings/SRV-08-deploy-server-request-limits.md) | Low | Deploy server has no HTTP timeouts, truncates large fragments silently, and holds a global lock across slow work | master, fix/preflow-scope, #10, #11 | Open |
| [SUP-02](findings/SUP-02-go-jose-jwk-cpu-dos.md) | Low | go-jose v4.1.5 (GO-2026-6810) lets an unauthenticated JWT burn CPU in verify_jwt | master, fix/preflow-scope, #10, #11 | Fixed on release (go-jose v4.1.9) |
| [SUP-05](findings/SUP-05-eol-unpinned-base-images.md) | Low | Runtime image is based on end-of-life Alpine 3.21, and no base image is pinned by digest | master, fix/preflow-scope, #10, #11 | Open |
| [SUP-06](findings/SUP-06-container-runtime-hardening.md) | Low | Container runtime hardening gaps: no supervision of caddygee-server, shared uid, deploy port on all interfaces, extra tools | master, fix/preflow-scope, #10, #11 | Open |
| [SUP-07](findings/SUP-07-cloudbuild-env-wipe-default-sa.md) | Low | cloudbuild.yaml deploy wipes the service's security env vars and runs as the default Cloud Build account | master, fix/preflow-scope, #10, #11 | Open |
| [SYS-02](findings/SYS-02-unmatched-requests-return-200.md) | Low | Requests no route handles get `200 OK` with an empty body, so routing failures look like success | master, fix/preflow-scope, #10, #11 | Fixed on security/fixes (404 inside each fragment and for unowned paths) |
| [SYS-03](findings/SYS-03-no-audit-trail-for-deploys-and-auth-failures.md) | Low | Deploys, config loads and auth failures leave no attributable audit trail | master, fix/preflow-scope, #10, #11 | Open |
| [SYS-05](findings/SYS-05-cl-te-connection-kept-open.md) | Low | Requests with both Content-Length and Transfer-Encoding keep the connection open, so trailing bytes run as a second request | master, fix/preflow-scope, #10, #11 | Open |
| [SYS-07](findings/SYS-07-debug-token-forwarded-to-upstreams.md) | Low | Debug tokens are forwarded to every tenant's upstream | master, fix/preflow-scope, #10, #11 | Duplicate of POL-19 (kept for its test) |
| [TRN-09](findings/TRN-09-when-parser-drops-cors-and-kvm-config.md) | Low | `when` re-parses inner policies with its own parser and drops CORS and KVM config, so a conditional CORS step allows any origin | master, fix/preflow-scope, #10, #11 | Open |
| [TRN-10](findings/TRN-10-duplicate-policy-names-overwrite.md) | Low | Two policy files with the same `name` silently replace each other, so a Step can run a different policy than the one reviewed | master, fix/preflow-scope, #10, #11 | Fixed on release (duplicate policy names fail the parse) |
| [TRN-11](findings/TRN-11-condition-parser-panics-on-unterminated-quote.md) | Low | An unterminated quote in a condition panics the transpiler | master, fix/preflow-scope, #10, #11 | Fixed on release (unterminated literals return an error; escapes in literals are unescaped) |
| [CLI-09](findings/CLI-09-consumers-iam-policy-v1-conditions.md) | Informational | Secret IAM read-modify-write uses policy version 1, so conditional bindings are not handled as the code assumes | #11 | Open |
| [POL-17](findings/POL-17-js-lib-dir-arbitrary-path.md) | Informational | `js_callout lib_dir` loads JavaScript from any directory on the gateway, and library errors are ignored | master, fix/preflow-scope, #10, #11 | Open |
| [SRV-09](findings/SRV-09-startup-and-process-supervision.md) | Informational | Startup reads a non-atomically written Caddyfile, and caddygee-server is not supervised after Caddy starts | master, fix/preflow-scope, #10, #11 | Open |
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
