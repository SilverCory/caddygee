# caddygee Policy Reference

All supported Apigee policy types and their Caddy directive equivalents.
Modules live in `modules/apigeecompat/`. The transpiler maps Apigee XML policy
types to these directives automatically during `caddygee-cli transpile`.

## Firestore integration

Several modules optionally connect to Cloud Firestore for distributed state.
Enable by adding `firestore_app` to your Caddyfile global options block:

```caddyfile
{
    firestore_app {
        project_id  my-gcp-project
        database_id (default)
    }
}
```

`project_id` is required; `database_id` defaults to `(default)`. On a deployed
caddygee, caddygee-server adds this block to the merged Caddyfile from
`FIRESTORE_PROJECT_ID` (or the detected project) and `FIRESTORE_DATABASE_ID`.

When `firestore_app` is configured:

| Directive | Behaviour without Firestore | Behaviour with Firestore |
|-----------|-----------------------------|--------------------------|
| `verify_api_key` | Fail-closed (503), or pass through with `passthrough` | Enforces — resolves key → app → product |
| `quota` | In-memory per-process counter | Distributed atomic counter in `quotas` collection |
| `kvm` | Static baked-in values only | Fetches live values from `kvm` collection with TTL cache |

### Firestore data model

On a deployed gateway, every route belongs to the project that deployed it. caddygee-server records that project in the `caddygee_project` variable for the route. Products, apps and KVM maps belong to a project too, and a route only sees its own project's data:

| Data | How it is scoped |
|---|---|
| Apps and products | `project` field. A key works only if its app and the matching product both belong to the route's project. Data with no `project` is rejected |
| KVM maps | Stored as `kvm/<project>__<map_name>` |
| Quota counters | Keyed by a hash of the project, the policy and the identifier |

`caddygee-server migrate` sets the project on existing data; see [Migrating existing data](infrastructure.md#migrating-existing-data). A hand-written Caddyfile run without caddygee-server has no project and sees unscoped data.

**`api_keys/{sha256(key)}`** — one document per API key (key is SHA-256 hashed), pointing at its app:
```json
{ "app_id": "a1b2c3d4e5f60708", "enabled": true }
```

**`apps/{app_id}`** — the developer app; `status` must be `"approved"`:
```json
{
    "name":         "my-app",
    "developer_id": "jane-example-com",
    "status":       "approved",
    "product_ids":  ["my-product"],
    "project":      "my-project"
}
```

**`developers/{developer_id}`** — the app's developer. If the document exists and belongs to the app's project, its `status` must be `"active"`, so deactivating a developer revokes all its apps' keys. Apps whose developer has no document, such as those `caddygee-cli consumers sync` creates, aren't affected:
```json
{ "email": "jane@example.com", "status": "active", "project": "my-project" }
```

**`api_products/{product_id}`** — the proxy's `base_path` must be one of `base_paths`, or `project_wide` must be `true` (see [`verify_api_key`](#verify_api_key)):
```json
{
    "name":           "my-product",
    "base_paths":     ["/orders"],
    "project":        "my-project",
    "quota_limit":    200,
    "quota_interval": 1,
    "quota_timeunit": "minute"
}
```

**`quotas/{sha256(project, policy, identifier)}_{window_start}`** — quota counters (auto-created):
```json
{ "count": 42, "window_end": "2026-10-14T12:01:00Z" }
```

**`kvm/{project}__{map_name}`** — KVM documents; field names must match `Get.assignTo` values from the Apigee XML:
```json
{ "getAuthApiBaseUrl": "auth.example.com" }
```

---

## Implementation checklist

- [x] `flow_state` — flow state initialisation (required first handler on every route)
- [x] `when` — runtime condition evaluation wrapping an inner handler
- [x] `assign_message` — header and body manipulation (AssignMessage)
- [x] `raise_fault` — short-circuit with a fixed error response (RaiseFault)
- [x] `google_auth` — send a Google OIDC ID token as Bearer to the audience's host (target authentication)
- [x] `verify_jwt` — verify RS256/RS512 JWT from Authorization header (VerifyJWT)
- [x] `verify_google_idtoken` — verify Google OIDC ID token and caller allowlist (VerifyGoogleIDToken, caddygee extension)
- [x] `js_callout` — execute inline JS against flow variables (Javascript)
- [x] `service_callout` — synchronous HTTP sub-request (ServiceCallout)
- [x] `spike_arrest` — per-server token-bucket rate limiting (SpikeArrest)
- [x] `cors` — CORS response headers + OPTIONS preflight (CORS)
- [x] `verify_api_key` — API key validation via Firestore (VerifyAPIKey)
- [x] `extract_vars` — extract request values into flow variables (ExtractVariables)
- [x] `quota` — per-key quota enforcement (Quota)
- [x] `kvm` — Key-Value Map: static entries + live Firestore overlay (KeyValueMapOperations)

---

## `flow_state`

**File:** `modules/apigeecompat/state.go`
**Apigee equivalent:** internal flow initialisation (not a policy — implicit in every proxy)
**Tests:** `state_test.go`

Injects a fresh `FlowState` into the request context. Must be the **first handler**
in every route. Seeds `environment.name` from the `ENVIRONMENT_NAME` environment
variable at provision time.

Also gates debug logging: if `DEBUG_SIGNING_KEY` is set and the request includes a valid
HMAC-signed debug token in `X-Apigee-Debug` header or `?_debug=` query param, verbose
per-handler logs are emitted for that request only. Tokens are issued via `POST /debug-token`
on the deploy server and carry the issuer's GCP identity (`debug_sub` log field).

```caddyfile
flow_state {
    base_path "/orders/v1"
}
```

| Option | Purpose | Required | Default |
|---|---|---|---|
| `base_path` | The proxy's base path. Must be a literal path starting with `/`: no whitespace, quotes, `\`, `{}`, `*`, `?`, `#` or `%`. Anything else fails provisioning | No | none (`proxy.pathsuffix` is the whole path) |

The transpiler emits this as the first handler of every proxy endpoint route, with the endpoint's base path.

`flow_state` fixes the path variables when the request arrives. Later rewrites such as `uri strip_prefix`, and policies that set a variable of the same name, don't change them. Each path is cleaned first: `//` is merged and `.` and `..` are resolved, so a path guard sees what Caddy's matchers and most backends see.

| Variable | Value for `GET /orders/v1//admin/users?x=1` with base path `/orders/v1` |
|---|---|
| `proxy.basepath` | `/orders/v1` |
| `request.path` | `/orders/v1/admin/users` |
| `proxy.pathsuffix` | `/admin/users` (empty for a request to the base path itself) |
| `request.uri` | `/orders/v1/admin/users?x=1` |

---

## `when`

**File:** `modules/apigeecompat/conditional.go`
**Apigee equivalent:** step-level `<Condition>` on any policy step
**Tests:** `conditional_test.go`

Evaluates an Apigee condition expression at request time. Invokes the inner handler
only when the condition is true; otherwise falls through to the next handler.

The block holds one handler directive, or one `route { ... }` block whose handlers run in written order. More than one fails to parse. The transpiler uses a `route` block for a TargetEndpoint flow or a conditional RouteRule with steps, so the condition is evaluated once for the whole group.

The inner handler is parsed by its own directive's parser, so it takes exactly the settings it takes outside `when`. Up to 0.9.0, a `cors`, `service_callout` or `kvm` inside `when` lost all its settings, and a `verify_api_key` or `quota` lost some. A `cors` with no origins allows every origin, so redeploy fragments that have steps like these.

The condition is parsed once when the config loads. A condition the evaluator can't fully parse makes the config fail to load, so a deploy containing it is rejected. That covers unknown operators, unbalanced parentheses, leftover tokens, unterminated strings, invalid regular expressions and unsupported `request.*` variables. Treating it as false instead would silently skip the step it guards, such as a key check.

| Operator | Aliases | Meaning |
|---|---|---|
| `=` | `==`, `Equals`, `Is` | Equal, case-sensitive |
| `!=` | `NotEquals`, `IsNot` | Not equal, case-sensitive |
| `:=` | `EqualsCaseInsensitive` | Equal, ignoring case |
| `>` `>=` `<` `<=` | `GreaterThan`, `GreaterThanOrEquals`, `LesserThan`, `LesserThanOrEquals` | Numeric when both sides are numbers, otherwise string order |
| `=\|` | `StartsWith` | Prefix, case-sensitive |
| `~` | `Matches`, `Like` | Whole-value glob: `*` is any run of characters, `?` is one character |
| `~~` | `JavaRegex` | Whole-value regular expression, in Go (RE2) syntax. Java-only syntax such as lookahead fails to parse |
| `~/` | `MatchesPath`, `LikePath` | Path glob: `*` matches within one segment, a `**` segment matches zero or more segments. `**` inside a segment fails to parse |
| `AND` `OR` `NOT` | `&&`, `\|\|`, `!` | `NOT` binds tightest, then `AND`, then `OR`. Parentheses group |

Compare with the unquoted word `null` to test whether a variable is unset or empty. Strings take double or single quotes. A backslash escapes only the quote that delimits the string (`\"` in `"..."`, `\'` in `'...'`); every other backslash is kept, so regular expression escapes such as `\d`, `\.`, `\s` and `\\` reach the pattern unchanged. Whitespace inside a string is kept exactly. Flow conditions use the same rules (see [Condition Translation](dev/transpiler.md#condition-translation-internalcondition)). All matching runs in time linear in the request path for a given pattern.

| Variable | Value |
|---|---|
| `request.verb` | HTTP method |
| `request.path`, `proxy.pathsuffix`, `proxy.basepath`, `request.uri` | See [`flow_state`](#flow_state) |
| `request.querystring` | Raw query string |
| `request.header.<name>` | First value of the header |
| `request.queryparam.<name>` | First value of the query parameter |
| `client.ip` | Client IP as Caddy resolves it |
| Any other name | The flow variable. Booleans and numbers set by `verify_jwt` or `js_callout` compare as their string form (`true`, `3`) |

```caddyfile
when environment.name = "preview" {
    reverse_proxy https://service-preview.run.app
}

when request.verb = "POST" AND proxy.pathsuffix = "/graphql" {
    verify_jwt {
        algorithm  RS256
        jwks_uri   https://login.example.com/v1/keys
        policy_name MyVerifyJWT
    }
}
```

The condition is the arguments to `when`. The transpiler writes it as one quoted token, which is taken as the whole condition. It collapses whitespace and strips one pair of wrapping parentheses outside string literals only, so each literal reaches `when` exactly as the bundle wrote it. In a hand-written `when`, quoted arguments stay string literals.

---

## `assign_message`

**File:** `modules/apigeecompat/assign_message.go`
**Apigee equivalent:** `AssignMessage` policy
**Tests:** `assign_message_test.go`

Manipulates request or response headers and body. Header and body values
support `{flowvar.X}` and bare `{X}` substitution. Substitution is a single
pass: a substituted value is inserted literally and never expanded again, so
client data copied into a header or flow variable can't name another variable.

| Placeholder | Resolves to | When unset |
|---|---|---|
| `request.*` variables listed under [`when`](#when), such as `{request.header.authorization}` | The value from the incoming request | Empty, as in Apigee |
| `client.ip`, `proxy.pathsuffix`, `proxy.basepath` | As in `when` | Empty |
| Any other name | The flow variable | Left as written |

To pass a caller's token on under another name before `google_auth` replaces
`Authorization`:

```caddyfile
assign_message {
    add_header x-user-token "{request.header.authorization}"
}
```

```caddyfile
assign_message {
    set_header  Authorization "Bearer {flowvar.token}"
    add_header  X-Forwarded-By "caddygee"
    remove_header X-Internal-Key
    phase       request
}
```

| Subdirective | Description |
|---|---|
| `set_header <name> <value>` | Replace header value (creates if absent) |
| `add_header <name> <value>` | Add header (appends if already present) |
| `remove_header <name>` | Remove header from request/response |
| `set_body <value>` | Replace request/response body |
| `phase request\|response` | Which phase to apply (default: `request`) |

---

## `raise_fault`

**File:** `modules/apigeecompat/raise_fault.go`
**Apigee equivalent:** `RaiseFault` policy

Short-circuits the handler chain and returns a fixed HTTP response immediately.
Used for method validation, auth failures, and error flows.

```caddyfile
raise_fault {
    status_code 405
    body        "{\"error\":\"MethodNotAllowed\"}"
}
```

| Subdirective | Description |
|---|---|
| `status_code <int>` | HTTP status code (default: 500) |
| `body <string>` | Response body (optional) |

---

## `google_auth`

**File:** `modules/apigeecompat/google_auth.go`
**Apigee equivalent:** `<Authentication><GoogleIDToken>` on a TargetEndpoint

Has the gateway send a Google OIDC ID token for the configured audience, minted with
Application Default Credentials, as `Bearer <token>` in `Authorization` (or the
configured `header`) to the upstream.
Required before `reverse_proxy` when targeting private Cloud Run services.

```caddyfile
google_auth https://my-service-abc123-nw.a.run.app
reverse_proxy https://my-service-abc123-nw.a.run.app
```

To keep the client's `Authorization` header for the backend, send the token in
`X-Serverless-Authorization` instead. Cloud Run checks the caller's identity in that
header when it is present, and passes `Authorization` (an end user's token, say)
through unchecked:

```caddyfile
google_auth https://my-service-abc123-nw.a.run.app {
    header X-Serverless-Authorization
}
reverse_proxy https://my-service-abc123-nw.a.run.app
```

| Setting | Values | Default |
|---|---|---|
| `header` | `Authorization` or `X-Serverless-Authorization` | `Authorization` |

The converter sets `header` from the target's `<Authentication><HeaderName>`. Other
header names are refused, since a backend might log or forward them. The gateway
always drops an `X-Serverless-Authorization` header the client sent, so Cloud Run
checks the gateway's token and not one the client chose.

Gateways up to 0.9.1 ignore `<HeaderName>` and always send the token in
`Authorization`, which replaces the client's. Rebuild proxies whose targets set
`<HeaderName>` after upgrading.

`google_auth` doesn't put the token on the request. It records the audience, and the
gateway's `reverse_proxy` transport adds the header when it sends the request. Handlers
never see the token, so `{http.request.header.Authorization}` in `respond`, `header`,
`header_up` or a later route reads only what the client sent.

The transport adds the token only when all of these hold. Otherwise it refuses the
request (`502`) and sends nothing:

| Condition | Why |
|---|---|
| The upstream's host is the audience's host | A token for one service must not reach another, including through a later route or a redirect |
| The upstream uses `https` with certificate verification, and any `tls_server_name` is the audience's host | Without verified TLS, anything on the path can read the token |
| The audience isn't the gateway's own (`CADDYGEE_AUDIENCE`) | A token for the gateway would reach every tenant's routes |

Audiences are compared by host alone: scheme, port, case and a trailing dot are
ignored, so `https://svc.example.com`, `http://SVC.example.com.` and
`https://svc.example.com:443` are one audience. Each audience belongs to the first
project to use it, or to the project `CADDYGEE_PATH_OWNERS` assigns it to, so one
project can't call another's service with the gateway's identity. The gateway's own
audience is reserved and refused at deploy, in any spelling.

The token is cached and refreshed automatically before expiry. The token source is
created on the first request, not at provisioning: on a metadata server, creating it
fetches a token, and validating a config (`caddy validate`, the `/deploy` gates, a
Cloud Build step) must not need one. Serving requests needs a service account; with
user credentials the first request fails. `service_callout` with an `audience` works
the same way.

The transport that adds the token is the one the `caddygee` config adapter gives
every `reverse_proxy` (see [Outbound connections from tenant routes](infrastructure.md#outbound-connections-from-tenant-routes)).
With the plain `caddyfile` adapter, `google_auth` sends no token.

---

## `verify_jwt`

**File:** `modules/apigeecompat/verify_jwt.go`
**Apigee equivalent:** `VerifyJWT` policy

Verifies a Bearer JWT from the `Authorization` header. On success, stores decoded
claims as flow variables under `jwt.<policy_name>.decoded.claim.<name>` for use by
downstream handlers. On failure, returns `401 Unauthorized` without leaking
internal error details.

Supports RS256 and RS512 with either a static PEM public key or a JWKS URI
(auto-refreshed every 5 minutes using a provisioned HTTP client with 10s timeout).
Validates `exp`, `nbf`, and, when configured, `iss`, `aud`, `sub` and additional
claims.

The request must carry exactly one `Authorization: Bearer <token>` header. Several
`Authorization` headers, or a value holding more than one token, get `401`, because
only one could be verified and the rest would reach the upstream unchecked.

```caddyfile
# JWKS endpoint (recommended)
verify_jwt {
    algorithm   RS256
    jwks_uri    https://login.example.com/oauth2/v1/keys
    issuer      https://login.example.com
    audience    https://api.example.com
    policy_name VerifyCustomerToken
}

# Static PEM key
verify_jwt {
    algorithm   RS512
    public_key  "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
    issuer      https://idp.example.com
    policy_name VerifyServiceToken
}
```

| Subdirective | Description |
|---|---|
| `algorithm RS256\|RS512` | JWT signing algorithm |
| `jwks_uri <url>` | JWKS endpoint URL (mutually exclusive with `public_key`). Fetched without following redirects, so use the final URL. Keys are cached for 5 minutes |
| `public_key <pem>` | PEM-encoded RSA public key |
| `issuer <string>` | Expected `iss` claim value |
| `audience <string>` | Expected `aud` claim value (optional) |
| `issuer_ref <variable>` | Flow variable holding the expected `iss`, read per request. An unset variable rejects the token |
| `audience_ref <variable>` | Flow variable holding the expected `aud`, read per request. An unset variable rejects the token |
| `subject <string>` | Expected `sub` claim value |
| `subject_ref <variable>` | Flow variable holding the expected `sub`, read per request. An unset variable rejects the token |
| `claim <name> <type> [array] value <value>...` | The claim must equal the value. `type` is `string`, `number` or `boolean`; types must match exactly, so `"3"` is not `3`. With `array`, the claim must be an array holding exactly these values, in any order. Repeatable |
| `claim <name> <type> [array] ref <variable>` | As above, with the expected value read from a flow variable per request. For an array, a string variable is split on commas. An unset variable rejects the token |
| `policy_name <string>` | Namespaces decoded claims in flow state (**required**) |

A literal and a `_ref` for the same claim are mutually exclusive.

### VerifyJWT transpilation

The transpiler maps the elements below. Any other element or attribute fails the
transpile with an error naming it, so no check the policy asks for is silently
dropped.

| Policy element | Subdirective |
|---|---|
| `<Algorithm>` | `algorithm` |
| `<PublicKey><Value>` (PEM text) | `public_key` |
| `<PublicKey><JWKS uri="...">` | `jwks_uri` |
| `<Issuer>` / `<Issuer ref>` | `issuer` / `issuer_ref` |
| `<Audience>` / `<Audience ref>` | `audience` / `audience_ref` |
| `<Subject>` / `<Subject ref>` | `subject` / `subject_ref` |
| `<AdditionalClaims><Claim name type array ref>` | `claim`. A literal array value is split on commas |
| `<IgnoreUnresolvedVariables>false` | none: unresolved variables always reject the token |
| `<DisplayName>`, `<Description>`, empty `<Properties/>` | none |

Rejected, among others: `<Source>`, `<Id>`, `<TimeAllowance>`, `<MaxLifespan>`,
`<SecretKey>`, `<AdditionalHeaders>`, `<PublicKey><Value ref>`, `<JWKS ref>` or
`uriRef`, `<Certificate>`, a `map` claim, an element with both a value and a `ref`,
and `<IgnoreUnresolvedVariables>true`.

---

## `verify_google_idtoken`

**File:** `modules/apigeecompat/verify_google_idtoken.go`
**Apigee equivalent:** none — caddygee extension (`<VerifyGoogleIDToken>` policy)

Verifies a Google-issued OIDC ID token from the `Authorization: Bearer` header, as sent
by Cloud Run service-to-service callers. Missing or invalid token or wrong `aud`:
`401`. Valid token whose email is not in the allowlist: `403`. On success, stores
`google_idtoken.<policy_name>.email`, `.sub` and `.hd` as flow variables.

An allowlist is required. Anyone can mint a Google ID token for any audience from
their own project, so without one the policy would authenticate nobody. A policy
without `<AllowedEmails>` fails the transpile, and a `verify_google_idtoken` without
`allowed_emails` fails to load. Emails are compared case-insensitively. An entry
`*@<domain>`, such as `*@my-project.iam.gserviceaccount.com`, allows every email at
exactly that domain, not its subdomains. No other wildcard is accepted.

The request must carry exactly one `Authorization: Bearer <token>` header; more get
`401`. After verifying the token, the policy removes the `Authorization` header, so
the upstream never receives it. The token's audience is the gateway, so an upstream
holding it could replay it to the gateway's other routes and to `/deploy`. Set
`forward_token` in a hand-written Caddyfile only when the upstream must see the
token; the transpiler never emits it.

Bundle policy (`<Audience>` and at least one `<Email>` are required; a missing or
blank value fails the transpile rather than producing an open route):

```xml
<VerifyGoogleIDToken name="VerifyCaller">
    <Audience>https://api.example.com</Audience>
    <AllowedEmails>
        <Email>caller@my-project.iam.gserviceaccount.com</Email>
    </AllowedEmails>
</VerifyGoogleIDToken>
```

Emitted Caddyfile:

```caddyfile
verify_google_idtoken {
    policy_name VerifyCaller
    audience    https://api.example.com
    allowed_emails caller@my-project.iam.gserviceaccount.com
}
```

| Policy element | Subdirective | Description |
|---|---|---|
| `name` attribute | `policy_name <string>` | Namespaces flow variables (**required**) |
| `<Audience>` | `audience <url>` | Expected `aud` claim, usually this service's Cloud Run URL (**required**) |
| `<AllowedEmails><Email>` (repeatable) | `allowed_emails <email>...` | Caller email allowlist, exact or `*@<domain>` (**required**) |
| none | `forward_token` | Keep the verified token in `Authorization` for the upstream (default: removed) |

---

## `js_callout`

**File:** `modules/apigeecompat/javascript_callout.go`
**Apigee equivalent:** `Javascript` policy
**Tests:** `javascript_callout_test.go`

Executes an inline JavaScript snippet using the goja ECMAScript 5.1 runtime. The
script reads and writes Apigee flow variables via `context.getVariable()` /
`context.setVariable()`. Runs with a configurable timeout; the runtime is pooled
for performance.

```caddyfile
js_callout MyScript {
    source     "context.setVariable('token', context.getVariable('request.header.authorization'));"
    timeout_ms 200
}
```

| Subdirective | Description |
|---|---|
| `source <string>` | Inline JavaScript source (**required**) |
| `source_base64 <string>` | The source, base64-encoded. The transpiler uses it when no Caddyfile quoting can carry the source |
| `timeout_ms <int>` | Execution timeout in milliseconds (default: 200) |
| `lib_dir <path>` | Directory of shared `.js` library files pre-loaded into every runtime |

Flow variable access from JS:
```js
var verb = context.getVariable("request.verb");
context.setVariable("my.custom.var", "value");
// Also available: context.requestMethod, context.requestPath,
//                 context.requestHost, context.requestHeaders, context.queryParams
```

---

## `service_callout`

**File:** `modules/apigeecompat/service_callout.go`
**Apigee equivalent:** `ServiceCallout` policy
**Tests:** `service_callout_test.go`

Executes a synchronous HTTP sub-request to an external service and stores the
response in flow variables. Supports `{flowvar.X}` substitution in the target URL.
The resolved URL is validated to use `http://` or `https://` (SSRF protection applied
both at provision time and after flow variable substitution).

Response is stored as:
- `<response_var>.content` — response body
- `<response_var>.status` — status string (e.g. `"200 OK"`)
- `<response_var>.statusCode` — status code as string (e.g. `"200"`)

```caddyfile
service_callout {
    target_url      https://{flowvar.getAuthApiBaseUrl}/verify
    method          GET
    response_var    SC-AuthApiVerify
    timeout_seconds 10
}
```

| Subdirective | Description |
|---|---|
| `target_url <url>` | Callout endpoint; supports `{flowvar.X}` (**required**) |
| `method <string>` | HTTP method (default: `GET`) |
| `request_body_var <string>` | Flow variable whose value becomes the request body |
| `response_var <string>` | Flow variable prefix for storing the response |
| `timeout_seconds <int>` | Request timeout (default: 10) |
| `audience <url>` | Attach the gateway's ID token for this audience. Must name the host of `target_url`, which must use `https`. The token is added per request, only to that host over verified TLS, so a redirect to another host fails the callout. Can't be the gateway's own audience |

> **Note:** Outbound request headers set via `<Add><Headers>` in Apigee's
> `ServiceCallout` XML are not supported. The transpiler emits a `# WARNING` comment
> when it detects this pattern.

---

## `spike_arrest`

**File:** `modules/apigeecompat/spike_arrest.go`
**Apigee equivalent:** `SpikeArrest` policy

Per-server token-bucket rate limiter. Rejects excess requests with
`429 Too Many Requests` and a JSON fault body matching Apigee's format.
The bucket is shared across all requests to the Caddy process (not per-client).

```caddyfile
spike_arrest 30ps
```

| Argument | Description |
|---|---|
| `<rate>` | Integer + `ps` (per second) or `pm` (per minute). e.g. `30ps`, `600pm` |

---

## `cors`

**File:** `modules/apigeecompat/cors.go`
**Apigee equivalent:** `CORS` policy

Adds `Access-Control-*` response headers to all responses. For `OPTIONS` preflight
requests, responds immediately with `204 No Content` without calling the next handler.

```caddyfile
cors {
    allow_origins      https://example.com https://www.example.com
    allow_methods      GET POST OPTIONS PUT DELETE
    allow_headers      Authorization Content-Type X-Api-Key
    expose_headers     X-Request-Id
    max_age            3600
    allow_credentials  true
}
```

| Subdirective | Description |
|---|---|
| `allow_origins <list>` | Allowed origin values; `*` permits any origin |
| `allow_methods <list>` | Allowed HTTP methods |
| `allow_headers <list>` | Allowed request headers |
| `expose_headers <list>` | Response headers browsers may access |
| `max_age <int>` | Preflight cache duration in seconds |
| `allow_credentials true` | Set `Access-Control-Allow-Credentials: true` |

---

## `verify_api_key`

**File:** `modules/apigeecompat/verify_api_key.go`
**Apigee equivalent:** `VerifyAPIKey` policy

Validates an API key against Firestore when `firestore_app` is configured. The
key is SHA-256 hashed, then resolved key → app → product (see
[Firestore data model](#firestore-data-model)): the key must be enabled, its app
approved, its developer active (when the developer has a document in the app's
project), and one of the app's products must cover the request path. A key header
sent more than once gets `401`.

Keys, apps, developers and products are cached for 5 minutes, so revoking any of
them takes up to 5 minutes to apply. A lookup that finds nothing is cached for 10
seconds. Each cache holds at most 10,000 found and 4,096 not-found entries, evicting
the least recently used, so random keys can't grow memory without bound.

Without Firestore the policy is fail-closed and returns `503`. Set `passthrough`
to let requests through unchecked instead.

On success, writes flow variables for downstream policies such as `quota`:

- `verifyapikey.<policy_name>.app_id`
- `verifyapikey.<policy_name>.app_name`
- `verifyapikey.<policy_name>.developer_id`
- `verifyapikey.<policy_name>.developer.app.name`
- `verifyapikey.<policy_name>.apiproduct.name`
- `verifyapikey.<policy_name>.apiproduct.developer.quota.limit`
- `verifyapikey.<policy_name>.apiproduct.developer.quota.interval` (seconds)
- `verifyapikey.<policy_name>.apiproduct.developer.quota.timeunit`

On failure, returns `401` with an Apigee-style fault: `oauth.v2.MissingAPIKey`
when no key is sent, `oauth.v2.InvalidAPIKey` otherwise.

A product of the route's project covers a request when:

| Product | Covers |
|---|---|
| `base_paths` lists the policy's `base_path` exactly (one trailing `/` ignored) | That proxy only. `/orders` doesn't cover a separate proxy at `/orders/v2` or `/ordersx` |
| `project_wide: true` | Every route of the product's `project` |
| Empty `base_paths`, or an entry of `""` or `/` | Nothing |

The transpiler sets `base_path` to the proxy's `BasePath`. The request path
isn't used, because a rewrite could move it under another product's base path
and let that product's keys in. Without `base_path`, every key is rejected.

```caddyfile
verify_api_key {
    api_key_ref request.header.x-api-key
    policy_name VA-ValidateServiceKeys
    base_path /orders
}
```

| Subdirective | Description |
|---|---|
| `api_key_ref <string>` | Apigee variable reference for where the key is read from |
| `policy_name <string>` | Namespaces flow variables set on success (default: `VerifyAPIKey`) |
| `base_path <path>` | The proxy's base path, which a product's `base_paths` must list. Without it every key is rejected |
| `collection <string>` | Firestore collection for the key index (default: `api_keys`). Not allowed in tenant fragments |
| `passthrough` | Allow requests through when Firestore is not configured (default: fail-closed 503) |

---

## `extract_vars`

**File:** `modules/apigeecompat/extract_variables.go`
**Apigee equivalent:** `ExtractVariables` policy
**Tests:** `extract_variables_test.go`, `extract_variables_source_test.go`

Extracts values from request headers, a named variable or the request path using `{varname}` placeholder
patterns and stores them as flow variables under a configured prefix. `*` in a pattern
matches one path segment without capturing.

```caddyfile
# Header extraction: "Bearer abc123" → auth.clienttoken = "abc123"
extract_vars {
    prefix         auth
    header_pattern authorization "Bearer {clienttoken}"
}

# Variable extraction: a ServiceCallout's body "status=ok" → auth.result = "ok"
extract_vars {
    prefix           auth
    variable_pattern calloutResponse.content "status={result}"
}

# Path extraction: "/passes/v1/passes/x/sn123" → applepass.serialnumber = "sn123"
extract_vars {
    prefix       applepass
    path_pattern "/passes/v1/passes/*/{serialnumber}"
}
```

| Subdirective | Description |
|---|---|
| `prefix <string>` | Namespace for extracted variables, e.g. `auth` → `auth.clienttoken` |
| `header_pattern <name> <pattern>` | Extract from a request header using `{var}` placeholders |
| `variable_pattern <variable> <pattern>` | Extract from a variable, resolved as in [`when`](#when): a supported `request.*` variable, `proxy.pathsuffix`, `proxy.basepath`, `client.ip`, `environment.name`, or a flow variable an earlier policy set. Nothing is extracted when it is empty. Provisioning fails for `response.*`, `message.*`, `error.*`, unsupported `request.*` variables and other Apigee built-ins the gateway doesn't set |
| `path_pattern <pattern>` | Extract from the request path; `*` matches one segment without capturing |

### ExtractVariables transpilation

`extract_vars` never reads anything but the request and flow variables, so the transpiler refuses any source it can't map exactly. A value the policy expects from a callout or token is never taken from a client header.

| Apigee | Result |
|---|---|
| `<Source>` absent, `request` or `message` | Accepted. The gateway runs ExtractVariables only in request flows, where `message` is the request |
| `<Source>` naming anything else (`response`, `calloutResponse`, ...) | Transpile error. Read a callout's body with `<Variable name="calloutResponse.content">` instead |
| `<Source clearPayload="true">` | Transpile error |
| `<Header name>` with one `<Pattern>` | `header_pattern`. A repeated header name or several `<Pattern>`s is a transpile error |
| `<Variable name>` with one `<Pattern>` | `variable_pattern`, reading that variable. A name `variable_pattern` refuses is a transpile error |
| `<URIPath>`, `<QueryParam>`, `<FormParam>`, `<JSONPayload>`, `<XMLPayload>`, any other element | Transpile error |

---

## `quota`

**File:** `modules/apigeecompat/quota.go`
**Apigee equivalent:** `Quota` policy
**Tests:** `quota_test.go`

Per-key quota enforcement using a sliding window counter. When `firestore_app` is
configured, the counter is stored in Firestore for distributed enforcement across
replicas. Without Firestore, falls back to an in-memory per-process counter.

The limit and interval can be static config values or resolved at request time from
flow variables (e.g. set by `verify_api_key`). Exceeding the quota returns
`429 Too Many Requests` with a JSON fault body matching Apigee's format.

If the Firestore check fails or takes longer than 5 seconds, the request gets `503` with the error code
`policies.ratelimit.QuotaUnavailable` instead of passing unchecked, so a Firestore outage takes
quota-protected routes down. Near the limit, concurrent requests in one window may all get `429`, but
never more than the limit pass. Counter documents are never deleted: set a Firestore TTL policy on
`quotas.window_end` to remove expired windows.

```caddyfile
# Static quota
quota {
    allow          10
    interval       60
    identifier_ref applepass.serialnumber
}

# Dynamic quota from API key metadata
quota {
    limit_ref      verifyapikey.VA-ValidateServiceKeys.apiproduct.developer.quota.limit
    interval_ref   verifyapikey.VA-ValidateServiceKeys.apiproduct.developer.quota.interval
    identifier_ref verifyapikey.VA-ValidateServiceKeys.app_id
}
```

| Subdirective | Description |
|---|---|
| `allow <int>` | Maximum requests per interval |
| `limit_ref <string>` | Flow variable that overrides `allow` at request time |
| `interval <int>` | Window size in seconds |
| `interval_ref <string>` | Flow variable that overrides `interval` at request time |
| `identifier_ref <string>` | Flow variable used as the per-key identifier; if empty, quota is global |
| `policy_name <string>` | The Apigee policy name; with the project, it keeps this policy's counters separate |

---

## `kvm`

**File:** `modules/apigeecompat/kvm.go`
**Apigee equivalent:** `KeyValueMapOperations` policy
**Tests:** `kvm_test.go`

Writes key-value entries into the request flow state so downstream handlers
(e.g. `service_callout`) can reference them via `{flowvar.X}`.

**Static mode** (always active): values baked in at transpile time from `<InitialEntries>`.

**Live mode** (when `firestore_app` is configured and `map_name` is set): values are
fetched from Firestore at request time with a TTL cache (from `<ExpiryTimeInSecs>`,
default 300s). Live values overlay static entries. Allows KVM values to be updated
without redeploying caddygee.

Apigee KVM scope is environment-level: each environment has its own Firestore document.
Update the document for the running environment; changes take effect within the TTL.

```caddyfile
# Transpiler output — static entries + live Firestore overlay
kvm {
    map_name         KVM-Prod-AuthApiBaseUrl
    cache_ttl_seconds 300
    entry            getAuthApiBaseUrl "auth.example.com"
}
```

Firestore document (`kvm/my-project__KVM-Prod-AuthApiBaseUrl` for a route deployed by `my-project`) — field names must match `Get.assignTo`
values from the Apigee XML (not the KVM key names):
```json
{ "getAuthApiBaseUrl": "auth.example.com" }
```

| Subdirective | Description |
|---|---|
| `entry <varname> <value>` | Static flow variable (baked in at transpile time; fallback when Firestore unavailable) |
| `map_name <string>` | The map's name; enables live mode. Read from `kvm/<project>__<map_name>`. May not contain `/` or start with `__` |
| `cache_ttl_seconds <int>` | How long to cache Firestore values (default: 300) |
