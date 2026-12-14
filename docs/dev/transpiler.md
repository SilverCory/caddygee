# Transpiler Pipeline

The transpiler converts an Apigee API proxy bundle (a directory tree) into either a fragment Caddyfile (for hot-reload deploys) or a complete Caddyfile (for standalone use). This document describes each stage of the pipeline and the key design decisions.

## Bundle Layout

An Apigee proxy bundle has this structure:

```
apiproxy/
├── <ProxyName>.xml          # Root descriptor: lists proxy/target endpoints
├── proxies/
│   └── default.xml          # ProxyEndpoint: base path, flows, route rules
├── targets/
│   └── default.xml          # TargetEndpoint: upstream URL, auth
└── policies/
    ├── AssignHeader.xml
    ├── ExtractToken.xml
    └── ...
```

The parser reads the root XML to locate endpoints and policies, then cross-references them by name.

## Pipeline Stages

### 1. Parse (`internal/apigee/parser.go`)

`apigee.Parse(dir string)` walks the `apiproxy/` directory and returns a `*apigee.Bundle`:

- Reads `apiproxy/*.xml` for the root descriptor
- Reads each proxy endpoint XML into `ProxyEndpoint` structs
- Reads each target endpoint XML into `TargetEndpoint` structs
- Reads each policy XML by element name (e.g. `<AssignMessage>`) into the matching struct field on `Policy`
- Policies are stored in `Bundle.Policies` keyed by their `name` attribute. Two files with the same name fail the parse, as they do in Apigee

**Adding support for a new policy XML element:** add a struct to `types.go` and a case in the `parsePolicy` switch in `parser.go`.

### 2. Transpile (`internal/transpiler/mapper.go`)

`transpiler.Transpile(bundle, opts)` maps a `Bundle` to a `CaddyConfig`:

1. For each `ProxyEndpoint`, `mapProxyEndpointRoutes` produces one `Route` matched on the endpoint's base path (`path <base> <base>/*`). Its handlers, in order:
   - A `FlowStateHandler`
   - The ProxyEndpoint PreFlow request steps
   - A `SubrouteHandler` holding the named flows, then a fallback route for requests no flow matches. The first nested route that matches runs. The fallback is added only when there is a PostFlow request step or no named flow, so requests no flow matches don't reach the upstream
   - `respond 404`, so a request no nested route handles never reaches another proxy's route
2. `mapFlow` produces each nested flow `Route`, and `targetHandlers` completes it and the fallback. Each nested route runs the rest of Apigee's order itself, because a flow-matched request never reaches the fallback:

| Order | Handlers | Source |
|---|---|---|
| 1 | `uri strip_prefix <base>` | Added by `mapProxyEndpointRoutes` |
| 2 | Flow request steps | Matching ProxyEndpoint flow (none in the fallback) |
| 3 | PostFlow request steps | ProxyEndpoint PostFlow |
| 4 | Target PreFlow request steps | TargetEndpoint the RouteRule selects |
| 5 | First matching target flow's request steps | TargetEndpoint flows. Each flow is a `when <condition> { route { ... } }` that runs the rest of the chain, so only the first match runs |
| 6 | Target PostFlow request steps | TargetEndpoint PostFlow |
| 7 | Response steps, reversed | All response steps (see below) |
| 8 | `google_auth`, `reverse_proxy` | TargetEndpoint connection |

With conditional RouteRules, steps 4 to 8 for each target are wrapped in one `when <route rule condition> { route { ... } }`, so the condition is evaluated once and a target's steps only run for its own requests. A target with no steps keeps the shorter form of one `when` per handler.

RouteRules are translated in order, and the first that matches wins, as in Apigee. A RouteRule with no TargetEndpoint (NoRoute) becomes `when <condition> { route { <proxy response steps> respond 200 } }`: a matching request runs the ProxyEndpoint response steps and gets `200` without reaching any backend. Rules after an unconditional RouteRule never run. An endpoint whose only rule is an unconditional NoRoute keeps the no-target handling: its flows run with no upstream, and a request nothing answers gets the endpoint's `404`.

**Response steps:** Apigee runs them as target PreFlow, target flow, target PostFlow, proxy PreFlow, proxy flow, proxy PostFlow. A response-phase `assign_message` wraps the `ResponseWriter` and acts after the handlers behind it return, so the last to run must come first in the chain. They're placed in reverse, after every request step and just before the upstream, so a request-phase fault skips them as in Apigee.

**Why one route per endpoint:** Caddy sorts top-level routes by their matchers, putting unmatched routes last. A separate PreFlow route would run after the flow route had already proxied the request, so its policies would never run; it would also apply to every proxy on the gateway. Nested routes keep their written order and stay inside the endpoint's base path. Nested routes must not start with `flow_state`, which would reset the flow variables the PreFlow set. The endpoint's `flow_state` carries the base path, so `proxy.pathsuffix` excludes it in the PreFlow as well as inside flows, where `uri strip_prefix` has already removed it from the URL.

**Route ordering note:** Caddy executes handlers in the order they appear in a `route` block. Response-phase handlers must be placed before `reverse_proxy` because `reverse_proxy` is terminal — execution doesn't return from it. A response-phase `assign_message` handler wraps the `ResponseWriter` and intercepts the response as it flows back.

**Matcher prefix:** when merging multiple bundles (e.g. `profile-api-v2` and `discount-api`), all named matchers receive a prefix derived from the bundle's base path (e.g. `profile_api_v2_`). This prevents matcher name collisions in the merged Caddyfile.

### 3. Emit (`internal/transpiler/emitter_caddyfile.go`)

`transpiler.EmitCaddyfile(cfg, opts)` serialises a `CaddyConfig` to a Caddyfile string. The `Options.Fragment` flag controls the output format:

**Fragment mode** (`--fragment`):
- Emits only named matchers + `route` blocks
- No global options block, no server block wrapper
- Used by the deploy endpoint when uploading a fragment to GCS

**Full Caddyfile** (`--cloud-run`):
- Prepends the Cloud Run global options block (`admin`, `auto_https off`, `trusted_proxies`, structured logging)
- Wraps routes in a server block (e.g. `:8080 { ... }`)
- Includes standard directives: `/health` endpoint, `/deploy` reverse proxy

The emitter uses `route` blocks (not `handle` blocks) for all routes. This preserves handler order exactly as specified — Caddy's `handle` blocks are subject to automatic ordering by the directive registration system, which doesn't apply to custom apigeecompat directives.

### 4. Merge (`internal/transpiler/merger.go`)

`transpiler.MergeFragments(dir, opts)` combines multiple fragment files into a single Caddyfile:

1. Lists all `*.caddyfile` files in the directory
2. Concatenates their content (each fragment is already indented for inclusion inside a server block)
3. Wraps in a server block
4. Prepends the global options block (when `opts.CloudRun` is true)

The `AdminAddress` in the merged config must match the running Caddy admin API port. This address is threaded through `Options.AdminAddress` → `cloudRunGlobalBlock` so that after a hot-reload the new config keeps the same admin socket.

## Options

```go
type Options struct {
    ListenAddress  string   // e.g. ":8080" (default ":443")
    Format         string   // "caddyfile" or "json"
    Fragment       bool     // emit fragment only (no server block)
    CloudRun       bool     // add Cloud Run global block + server directives
    TrustedProxies []string // CIDR ranges for trusted_proxies static
    AdminAddress   string   // Caddy admin API address (default "localhost:2019")
    MatcherPrefix  string   // prefix for all named matchers
    SkipPolicies   []string // unsupported, non-security policies to drop
}
```

## Condition Translation (`internal/condition/`)

A flow's `<Condition>` decides which flow's policies run, so the translator either reproduces it exactly or fails the transpile with an error that shows the condition. It never drops part of a condition.

`condition.Translate(node, basePath)` turns the condition into negation normal form. Each conjunct that fits a named-matcher field goes there; the rest become one [CEL `expression`](https://caddyserver.com/docs/caddyfile/matchers#expression) in the same matcher.

| Apigee | Caddy matcher |
|---|---|
| `request.verb = "GET"`, `!=`, `~~ "^(GET\|HEAD)$"` | `method GET` / `not method GET` |
| `(request.verb = "POST") or (request.verb = "DELETE")` | `method POST DELETE` |
| `proxy.pathsuffix MatchesPath "/items/*"` | `path_regexp "^(?i:/orders)/items/[^/]*$"` |
| `proxy.pathsuffix =`, `StartsWith`, `Matches`, `JavaRegex` | `path_regexp`, anchored |
| `request.path ...` | `path_regexp` on the full path, without the base path |
| `request.header.X = "v"` | `header X "v"`, or `header_regexp` when the value holds `*`, braces or quotes |
| `request.header.X != null` / `= null` | `header X *` / `not header X *` |
| `request.header.X Matches`, `StartsWith`, `JavaRegex` | `header_regexp` |
| `request.queryparam.q = "v"` | `expression "({http.request.uri.query.q} == 'v')"` |
| OR across variables, a repeated variable under AND, NOT of a compound | `expression` using `method()`, `path_regexp()`, `header_regexp()` |

Path semantics:

| Rule | Why |
|---|---|
| `*` matches within one path segment, `**` across any number | Apigee MatchesPath. Caddy's `path` glob differs, so it is never used for flow conditions |
| The path after the base path is matched case-sensitively; the base path itself case-insensitively | Apigee compares paths case-sensitively; the endpoint route's `path` matcher is case-insensitive |
| `path_regexp` runs on Caddy's cleaned path | Doubled slashes and `..` can't steer a request past a flow |
| Every pattern is an RE2 regexp | Matching time is linear in the path length, whatever the glob |
| `JavaRegex` must compile as RE2 and may only anchor at its ends | Java-only syntax and inner anchors fail the transpile |

These fail the transpile: `environment.name` (a matcher can't read flow variables, and the deploy server refuses `{env.*}`; use a step condition or RouteRule), other variables (`request.content`, `client.ip`, flow variables), a variable used alone as a boolean, `>`/`<` comparisons, `null` comparisons on query parameters, and header or query names outside `[A-Za-z0-9_.-]`.

`condition.MatchesPathRegexp` exposes the glob translation for the runtime `when` evaluator.

String literals are read by `condition.ScanLiteral`, which the `when` evaluator also uses, so a flow condition and the same condition on a step mean the same thing:

| Rule | Why |
|---|---|
| A backslash escapes only the delimiting quote; every other backslash is kept | `~~ "/users/\d+"` must stay a digit class, and `\.` a literal dot. Removing backslashes would make a flow skip the paths its auth steps were written for |
| Tokens are separated by space, tab, CR and LF only | Both parsers split a condition at the same places |
| Whitespace inside a literal is kept; `normaliseCondition` collapses it and strips wrapping parentheses only outside literals | `"a  b"` must not reach `when` as `"a b"` |
| A backslash before the closing quote leaves the literal unterminated, and the transpile fails | `"a\\"` can't be read two ways |

`FuzzTRN2JavaRegexFlowAgreesWithWhen` (`modules/apigeecompat`) and `FuzzTRN2StepConditionReachesWhenUnchanged` (`internal/transpiler`) check both evaluators agree.

## Failing closed

`Transpile` collects every problem in the bundle and reports them together. Nothing is emitted as a comment in place of a policy or condition.

| Problem | Result | Override |
|---|---|---|
| Policy type with no gateway module | Error naming the policy and type | `--skip-policy <name>`, unless the type is in the never-skip list |
| Never-skip type: authentication, authorisation, threat protection, rate limits, `FlowCallout`, code callouts (see `neverSkipTypes` in `policies.go`) | Error | None |
| Step naming no policy | Error | None |
| Two policy files with the same `name` | Parse error | None |
| `Javascript` whose resource can't be read | Error | None |
| Flow condition not translatable exactly | Error showing the condition | None |
| `ExtractVariables` reading anything but request headers or a readable variable: `<Source>` other than `request`/`message`, `<URIPath>`, `<QueryParam>`, payloads, `<Variable name="response.*">` (see [ExtractVariables transpilation](../policies.md#extractvariables-transpilation)) | Error naming the policy | None |
| Target flow condition that doesn't parse | Error naming the target endpoint and flow | None |
| Non-`AssignMessage` step in a response flow (the gateway can only change the response with `assign_message`) | Error naming the policy | None |
| `AssignMessage` whose `AssignTo type` differs from the phase it runs in | Error naming the policy | None |
| Response step whose condition reads `response.*`, `message.*` or `error.*` (`when` evaluates it before the upstream is called) | Error naming the policy | None |
| PreFlow/PostFlow response steps on an endpoint with no flow and no target | Error | None |
| RouteRule naming a TargetEndpoint the bundle lacks, or one with no `URL` | Error | None |
| Base path outside `/[A-Za-z0-9._~-]` segments | Error | None |
| Target URL not `http(s)://host[:port]` | Error | None |
| Policy name outside Apigee's `[A-Za-z0-9._$% -]` | Error | None |
| Bundle value Caddyfile can't carry | Error naming the policy and field | None |

### Writing bundle values into the Caddyfile

The emitter writes every bundle value through one quoting helper, `caddyfileToken`, so a value is always exactly one token and reaches the module unchanged.

| Value | Written as |
|---|---|
| Only `[A-Za-z0-9._~:/=+,@%*-]` | Bare, where the field allowed bare values before |
| One line, no `\"` | `"..."` with `"` escaped as `\"` |
| Several lines, or a `\"`, and no backtick | `` `...` `` |
| Several lines and a backtick, no `\"` | `"..."` across lines |
| `{$` anywhere, control characters, invalid UTF-8 | Refused: Caddy expands `{$VAR}` from its environment before parsing and has no escape for it |
| Both a backtick and `\"` | Refused, except JavaScript source, which falls back to `source_base64` |

Fields with their own syntax are validated instead of quoted: header names (RFC 9110 tokens), matcher header names, target URLs and base paths. The first argument of a directive may not start with `/` or `@` or be `*`, which Caddy would read as a request matcher. Step conditions go to `when` as one quoted token.

## Caddyfile Fragment Contract

A fragment is a snippet of Caddyfile text that can be inserted verbatim inside a server block. It must:

- Start with named matcher definitions (`@matcherName { ... }`)
- Follow with one `route @matcherName { ... }` block per proxy endpoint, with the flows nested inside it
- Use the `MatcherPrefix` option to avoid name collisions when merged

Example fragment for a proxy at `/orders` that checks a key in PreFlow:

```caddyfile
	@orders__endpoint_default {
		path /orders
		path /orders/*
	}
	@orders_get_order {
		method GET
		path_regexp "^(?i:/orders)/items/[^/]*$"
	}

	route @orders__endpoint_default {
		flow_state {
			base_path "/orders"
		}
		verify_api_key {
			api_key_ref request.header.x-api-key
			policy_name CheckKey
		}

		route @orders_get_order {
			uri strip_prefix /orders
			reverse_proxy https://orders-service.internal
		}
	}
```

## CLI Commands

```bash
# Transpile a proxy bundle to a fragment
caddygee-cli transpile --input ./apiproxy --fragment --output service.caddyfile

# Transpile with full Cloud Run global block
caddygee-cli transpile --input ./apiproxy --cloud-run --output Caddyfile

# Merge all fragments in a directory into a complete Caddyfile
caddygee-cli merge --input ./fragments-dir --cloud-run --output Caddyfile

# Validate a Caddyfile without starting the server
caddy adapt --config Caddyfile --adapter caddyfile --validate
```
