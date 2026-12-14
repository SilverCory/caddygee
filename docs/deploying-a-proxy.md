# Deploying a Proxy to caddygee

This guide walks through deploying an Apigee proxy bundle to a running caddygee instance. The same steps apply to any service.

## Prerequisites

- `caddygee` CLI built and on your `$PATH` (see [Building](#building-the-cli))
- A GCP service account in the **caller project** with `roles/run.invoker` on the caddygee Cloud Run service (see [Service account permissions](#service-account-permissions))
- Credentials for that service account, or permission to impersonate it (see [Tokens](#tokens))

## Overview

```
apiproxy/  ──transpile──►  my-api.caddyfile  ──POST /deploy──►  caddygee
                              (fragment)                              │
                                                               validate + merge
                                                                      │
                                                               GCS + Caddy reload
```

The deploy endpoint authenticates callers via Google OIDC ID tokens. It extracts the **GCP project ID** from the service account email and namespaces the fragment under `<project-id>/my-api.caddyfile` in GCS.

## 1. Build the CLI

```bash
go build -o caddygee ./cmd/caddygee
```

Or install to `$GOPATH/bin`:

```bash
go install ./cmd/caddygee
```

## 2. Transpile the proxy bundle

Run from the root of your API proxy repository:

```bash
mkdir -p fragments
caddygee transpile \
  --input  services/my-api/proxy/apiproxy \
  --output fragments/my-api.caddyfile \
  --fragment
```

`--fragment` emits bare route content only (no server block). This is the format the `/deploy` endpoint expects. The file name, without `.caddyfile`, is the service name the fragment is stored under. It must match `[a-z0-9][a-z0-9_-]{0,62}`.

Verify the output looks reasonable:

```bash
cat fragments/my-api.caddyfile
```

## 3. Deploy

```bash
caddygee deploy \
  --url https://gateway.example.com/deploy \
  --audience https://gateway.example.com \
  --impersonate-service-account <your-sa>@<your-project>.iam.gserviceaccount.com \
  --dir fragments \
  --changed-only
```

`deploy` sends each `<name>.caddyfile` in `--dir` to `POST /deploy`, reports each one, carries on after a failure, and exits non-zero if any failed. It only sends to `https://` URLs.

| Flag | Purpose |
|------|---------|
| `--url` | The `/deploy` endpoint. Required |
| `--audience` | Must exactly match `CADDYGEE_AUDIENCE` on the server, including the scheme and with no trailing slash |
| `--dir` | Directory of `<name>.caddyfile` fragments. Required |
| `--changed-only` | Skip fragments identical to the copy the server has stored |
| `--prune` | Remove fragments stored for your project that aren't in `--dir`. Refused when `--dir` has no fragments |
| `--dry-run` | Print what would be deployed and removed, and change nothing |
| `--impersonate-service-account` | Mint the token by impersonating this service account (see [Tokens](#tokens)) |
| `--token-file` | Use a token you minted yourself, from a file or `-` for stdin. It isn't refreshed |
| `--insecure` | Allow an `http://` URL, for testing against a local server |

`--changed-only` and `--prune` use `GET /deploy`, added in caddygee 0.8.0. Leave `--prune` off where builds from several branches deploy to the same gateway: a branch without someone else's new proxy would remove it.

### Tokens

`/deploy` identifies the caller by the ID token's `email` claim, so the token must carry it.

| Where `deploy` runs | Use |
|---|---|
| Cloud Build | `--impersonate-service-account` with the build's own service account, which needs `roles/iam.serviceAccountTokenCreator` on itself. Cloud Build's metadata server can't mint a token with the `email` claim |
| Your machine, with `gcloud auth application-default login` | `--impersonate-service-account`, with `roles/iam.serviceAccountTokenCreator` on the service account. User credentials can't mint ID tokens for an audience |
| Cloud Run, GCE or GKE as the service account, or with a service account key in `GOOGLE_APPLICATION_CREDENTIALS` | No token flag. Application Default Credentials are used |

A `200 OK` response for a fragment means the fragment passed all three validation gates, Caddy on the instance that served the request has reloaded, and the fragment is stored in GCS. Other instances reload within `CONFIG_SYNC_INTERVAL` (default 30s).

### Validation gates

| Gate | What it checks |
|------|---------------|
| 0 | The fragment policy (below): the fragment only uses what the transpiler emits |
| 1 | Fragment is valid Caddyfile syntax in isolation |
| 2 | Merged config (all stored fragments + this one) is valid |
| 3 | Caddy accepts the merged config via its admin API (auto-rolls back on failure) |

Only after every gate passes is the fragment written to GCS.

### Fragment policy

Every tenant's fragment is merged into the gateway's single site block, so the server only accepts fragments limited to the tenant's own routes. `caddygee-cli transpile --fragment` output passes as long as the proxy has a base path other than `/` and its targets are external addresses. Hand-written fragments must follow the same rules.

| Rule | Why |
|---|---|
| Only named matchers (`@name { ... }`) and `route` blocks at the top level | Site-level directives such as `bind`, `tls`, `log` or `handle_errors` change the listener for every tenant |
| Every top-level route matches a fixed path prefix, not `/`, `*`, `/deploy` or `/health` | A catch-all route would run for other tenants' requests and the gateway's own endpoints |
| Handlers are limited to `rewrite`, `reverse_proxy`, `respond`, `error`, `header` and the apigeecompat policies | Handlers such as `file_server`, `templates` and `metrics` expose the gateway's files, environment or traffic |
| Matchers are limited to `path`, `path_regexp`, `method`, `header`, `header_regexp`, `query`, `host`, `not` and `expression`. Values other than regular expressions can't contain `{` or `}` | `file`, `vars`, `remote_ip` and the rest read the gateway's files or internal state; placeholders in values read its environment |
| An `expression` may only combine `&&`, `\|\|`, `!`, the `method`, `path_regexp`, `header_regexp` and `header` functions with literal arguments, and `==`, `!=`, `startsWith`, `endsWith`, `contains` or `matches` on string literals and request placeholders | CEL's `ph()` reads any placeholder, including `env.*` and `file.*`, and CEL can build the name. Allowed placeholders, written `{name}` or `ph(req, 'name')` with a literal name: `http.request.method`, `http.request.host`, `http.request.uri`, `http.request.uri.path`, `http.request.uri.query`, `http.request.uri.query.<param>`, `http.request.header.<Field>` |
| No `import`, `{$VAR}`, `{env.*}` or `{file.*}` | They read the gateway's files and environment |
| Upstreams, `service_callout` targets and `verify_jwt` JWKS URLs are `host:port` with an external IP address or a fully qualified host name. No network prefix (`tcp/`, `unix/`), no loopback, link-local, private, CGNAT or unspecified address (including IPv4-mapped IPv6), no single-label, `localhost`, `*.local` or `*.internal` name, no placeholders. Names aren't resolved at deploy time | These reach the admin API, the deploy server or the metadata server, which holds the gateway's credentials. Caddy checks the resolved address again on every connection, see [Outbound connections from tenant routes](infrastructure.md#outbound-connections-from-tenant-routes) |
| `reverse_proxy` may set only its upstreams, `header_up`, `header_down`, `flush_interval` and an `http` transport | Health checks, `dynamic` upstreams, `handle_response`, load balancing and other transports connect to or act on things the policy can't check |
| The `http` transport may set only `tls`, `tls_server_name` (no placeholders), `tls_timeout`, `dial_timeout`, `dial_fallback_delay`, `response_header_timeout`, `expect_continue_timeout`, `keepalive*`, `compression`, `max_conns_per_host`, `versions 1.1 2`, `max_response_header`, `read_buffer` and `write_buffer` | `resolvers`, `network_proxy`, `forward_proxy_url`, `local_address` and `proxy_protocol` choose another address. `tls_insecure_skip_verify` and client certificates weaken TLS or read files |
| `js_callout` can't set `lib_dir` | It reads files from the gateway |
| `verify_google_idtoken` can't set `forward_token` | The caller's token has the gateway's audience, so the upstream could replay it against `/deploy` or other proxies |
| A route using `google_auth` proxies only to its audience's host, over `https`, with any `tls_server_name` naming that host. `google_auth` and `service_callout` audiences are http(s) URLs and can't be the gateway's own `CADDYGEE_AUDIENCE`, in any spelling | The gateway's ID token authenticates as the gateway. The transport adds it only for the audience's host over verified TLS, so these routes would fail at runtime; a token for the gateway's audience would reach every tenant's routes |
| At most 1 MiB, 20,000 tokens, 200 top-level routes and 100 upstreams (`reverse_proxy` upstreams, `service_callout` targets and `verify_jwt` JWKS URLs) | Every instance checks every stored fragment at cold start and on each sync, so one fragment's size sets how long that takes for every tenant. Split a larger proxy into several fragments |

Stored fragments are checked again on every instance at cold start and on each sync. One that fails is left out of the running config, and the server logs a warning naming it.

### Path ownership

A project owns the path prefixes its routes match, and the ID token audiences its `google_auth` and `service_callout` policies use. No other project can route those prefixes or anything nested in them. Paths are compared without case, as Caddy matches them. Audiences are compared by host alone, ignoring scheme, port, case and a trailing dot, so `https://svc.example.com:443` is the same claim as `https://svc.example.com`.

A top-level route's path must be a fixed prefix that Caddy matches literally, so the claim and Caddy's routing can't disagree:

| Allowed | Refused (`400`) |
|---|---|
| Segments of ASCII letters, digits and `._~-`, such as `/orders/v2` | Glob and escape characters: `?`, `[`, `]`, `\`, `%`, and `*` anywhere but the end |
| Ending in nothing, `/`, `/*` or `*` (`/orders`, `/orders/`, `/orders/*`, `/orders-*`) | Non-ASCII characters, empty segments (`//`), and `.` or `..` segments |

The transpiler only emits base paths of this form. `CADDYGEE_PATH_OWNERS` entries follow the same rule.

| Situation | Result |
|---|---|
| The operator assigned the prefix in `CADDYGEE_PATH_OWNERS` | Only that project can deploy it; others get `409` |
| Unassigned, and no other project routes it | The deploy claims it |
| Unassigned, and another project already routes it or a prefix containing it | `409` |
| The project redeploys a fragment that routes the same path | It keeps its claim, with the original claim time |
| The project moves a path to another of its services | It keeps its claim while either fragment routes it |
| The project redeploys without a path, or deletes the fragment | The path is released, and any project can claim it |
| Two stored fragments from different projects overlap, for example from before this check existed | Each path goes to the project that claimed it first. A fragment that lost any of its paths is dropped with a warning, but keeps the paths it won |

A path's claim time is recorded when it is first claimed, not taken from the object, because GCS resets an object's creation time whenever it is overwritten. See [Path ownership records](infrastructure.md#path-ownership-records).

The server wraps each fragment in a `handle` block matching only its own prefixes. A request routed into a fragment never reaches another project's routes. A request its routes don't answer gets a 404, as does any path no project owns.

### Checking the bucket before an upgrade

`caddygee-server check` reads every fragment in `CONFIG_BUCKET` and reports which ones the server would serve, and why it would drop the rest. It changes nothing. Run it with the new image and the gateway's settings before deploying a version with stricter checks:

```bash
docker run --rm \
  -e CONFIG_BUCKET=<bucket> -e CADDYGEE_PATH_OWNERS="<owners>" \
  -e GOOGLE_APPLICATION_CREDENTIALS=/adc.json \
  -v "$HOME/.config/gcloud/application_default_credentials.json:/adc.json:ro" \
  --entrypoint caddygee-server ghcr.io/silvercory/caddygee:<version> check
```

It exits `0` when every fragment would be served, `1` when some wouldn't, and `2` when it couldn't read the bucket.

### Error responses

| Status | Meaning |
|--------|---------|
| `400` | Invalid `X-Service-Name` header, empty body, fragment syntax error, or the fragment policy rejected it (the reason is in the response) |
| `401` | Missing or invalid OIDC token, or the caller isn't in `CADDYGEE_ALLOWED_CALLERS` |
| `409` | Another project owns one of the fragment's paths (see [Path ownership](#path-ownership)) |
| `422` | Fragment is valid on its own but breaks the merged config |
| `503` | Caddy rejected the reload (config was rolled back automatically) |
| `404` | `DELETE` only: no fragment with that name for the caller's project |
| `500` | Caddy reloaded but storing the fragment in GCS failed. Retry; the instance reverts to the bucket on its next sync |
| `405` | `GET` on a server older than 0.8.0, which can't list fragments |

## 4. Verify the deployment

Check the Cloud Run logs:

```bash
gcloud run services logs read caddygee \
  --region=<region> \
  --project=<caddygee-project> \
  --limit=50
```

You should see a line like:

```
deployed <your-project>/my-api successfully
```

To confirm the route is live:

```bash
curl -I https://gateway.example.com/<base-path>/
```

## Fragment storage

Fragments are stored in GCS at:

```
gs://<config-bucket>/<project-id>/my-api.caddyfile
```

On the next container cold start, caddygee fetches all fragments from GCS and rebuilds the Caddyfile automatically — no re-deploy needed.

## Environments

The `ENVIRONMENT_NAME` env var on the Cloud Run service controls which conditional target endpoints are active (e.g. `preview`, `preprod`, `prod`).

The proxy bundle's conditional logic (e.g. `when environment.name = "preprod"`) selects the correct backend URL automatically — no changes to the fragment are needed when deploying to a different environment. Just deploy to the caddygee instance that has the matching `ENVIRONMENT_NAME`.

## Service account permissions

### Caller project (one-time setup per project)

Each project deploying a proxy needs a service account granted `roles/run.invoker` on the caddygee Cloud Run service. This allows it to call `/deploy` and mint OIDC ID tokens with the correct audience. The deploy endpoint extracts the **project ID** from the SA email to namespace fragments in GCS (`<project-id>/my-api.caddyfile`).

```bash
gcloud run services add-iam-policy-binding caddygee \
  --region=<region> \
  --project=<caddygee-project> \
  --member="serviceAccount:<caller-sa>@<caller-project>.iam.gserviceaccount.com" \
  --role="roles/run.invoker"
```

### caddygee service account (already provisioned)

The caddygee service account is provisioned by Terraform with everything it needs:

| Role | Resource | Purpose |
|------|----------|---------|
| `roles/storage.objectAdmin` | config bucket | Read/write Caddyfile fragments |
| `roles/datastore.user` | project | Firestore access |

No action needed here unless caddygee needs access to additional GCP resources.

## Fragment encoding notes

### PEM public keys and JavaScript source

The transpiler quotes multi-line values such as `verify_jwt` `public_key` and `js_callout` `source` with backticks, or with double quotes when the value holds a backtick, so they are preserved literally. JavaScript that neither can carry is written as `source_base64`. See [Writing bundle values into the Caddyfile](dev/transpiler.md#writing-bundle-values-into-the-caddyfile). If you hand-edit a fragment or write one without the CLI, make sure these fields use backtick-quoted strings with **real newlines** — not JSON `\n` escape sequences.

**Correct:**
```caddyfile
verify_jwt {
    public_key `-----BEGIN PUBLIC KEY-----
MIIBIjAN...
-----END PUBLIC KEY-----`
}
```

**Wrong (will fail at Caddy provision time):**
```caddyfile
verify_jwt {
    public_key "-----BEGIN PUBLIC KEY-----\nMIIBIjAN...\n-----END PUBLIC KEY-----"
}
```

The same applies to `js_callout source`.

## Updating or removing a proxy

**Update:** repeat steps 2 and 3 with the revised bundle. The new fragment overwrites the previous one in GCS.

**Remove:** delete the fragment file and run `deploy` with `--prune`, or send `DELETE /deploy` with the service name. Either way the server validates the config without the fragment, reloads, then deletes it from GCS:

```bash
curl -sS -X DELETE https://gateway.example.com/deploy \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Service-Name: my-api"
```

## Calling /deploy without the CLI

Mint a token with the `email` claim, then send it on stdin so it stays out of `curl`'s arguments:

```bash
TOKEN=$(gcloud auth print-identity-token \
  --audiences="https://gateway.example.com" \
  --impersonate-service-account=<your-sa>@<your-project>.iam.gserviceaccount.com \
  --include-email)

printf 'Authorization: Bearer %s\n' "$TOKEN" |
  curl -sS --proto '=https' -X POST https://gateway.example.com/deploy \
    -H @- -H "X-Service-Name: my-api" \
    --data-binary @fragments/my-api.caddyfile
```

| Request | Purpose |
|---|---|
| `POST /deploy` with `X-Service-Name` and the fragment as the body | Create or replace a fragment |
| `DELETE /deploy` with `X-Service-Name` | Remove a fragment. `404` if it doesn't exist |
| `GET /deploy` | List your project's fragments as `{"fragments":[{"name":"my-api","sha256":"<hex>"}]}`. The hash is of the stored fragment, which is exactly what was posted |
