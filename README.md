# caddygee

A Caddy-based API gateway that replaces Apigee for services running on Google Cloud Run. Transpiles Apigee proxy bundles into Caddyfile configuration and serves multiple services from a single instance with hot-reload support.

[![CI](https://github.com/SilverCory/caddygee/actions/workflows/ci.yml/badge.svg)](https://github.com/SilverCory/caddygee/actions/workflows/ci.yml)
[![Release](https://github.com/SilverCory/caddygee/actions/workflows/release.yml/badge.svg)](https://github.com/SilverCory/caddygee/actions/workflows/release.yml)

## Overview

caddygee consists of three binaries:

| Binary | Path | Purpose |
|--------|------|---------|
| `caddy` | `cmd/caddy/` | Custom Caddy build with apigeecompat modules baked in |
| `caddygee-cli` | `cmd/caddygee/` | Transpiler CLI: converts Apigee proxy bundles to Caddyfile fragments |
| `caddygee-server` | `cmd/caddygee-server/` | Deploy endpoint: receives fragments, stores in GCS, hot-reloads Caddy |

## How It Works

```
[User project Cloud Build]
  caddygee-cli transpile --fragment → POST /deploy with OIDC token

[caddygee-server /deploy handler]
  1. Validate OIDC token
  2. Validate fragment (caddy adapt)
  3. Validate merged full config (caddy adapt)
  4. POST localhost:2019/load (Caddy hot reload)
  5. Write fragment to GCS

[Cold start / restart]
  Fetch all fragments from GCS → merge → start Caddy
```

Each service pushes its own Caddyfile fragment independently. A broken fragment from one service cannot affect other services — three validation gates catch syntax errors and provisioning failures before any reload happens.

## Quick Start

### Build

```bash
make build-cli    # builds caddygee-cli
make build-caddy  # builds caddy (custom with apigeecompat modules)
```

### Transpile a proxy bundle

```bash
# Fragment mode (for pushing to /deploy endpoint)
caddygee-cli transpile \
  --input ./services/my-api/proxy/apiproxy \
  --fragment \
  --output my-api.caddyfile

# Full Caddyfile mode (for standalone Cloud Run use)
caddygee-cli transpile \
  --input ./services/my-api/proxy/apiproxy \
  --cloud-run \
  --output Caddyfile
```

### Merge fragments locally

```bash
# Merge all *.caddyfile files from a directory into a single Caddyfile
caddygee-cli merge \
  --input ./fragments/ \
  --cloud-run \
  --output Caddyfile

# Validate the result
caddy adapt --config Caddyfile --adapter caddygee > /dev/null
```

### Run locally

```bash
export ENVIRONMENT_NAME=preview
export GOOGLE_APPLICATION_CREDENTIALS=/path/to/service-account.json

# Transpile and merge all proxy bundles first
for svc in services/*/proxy/apiproxy; do
  name=$(basename $(dirname $(dirname $svc)))
  caddygee-cli transpile --input $svc --fragment --output /tmp/frags/$name.caddyfile
done
caddygee-cli merge --input /tmp/frags --cloud-run --output /tmp/Caddyfile

./caddy run --config /tmp/Caddyfile --adapter caddygee
```

### Test

```bash
make test        # go test ./...
make test-race   # go test -race ./...
```

## CLI Reference

### `caddygee-cli transpile`

Converts an Apigee `apiproxy/` bundle to Caddyfile.

| Flag | Default | Description |
|------|---------|-------------|
| `--input` | required | Path to the `apiproxy/` directory |
| `--output` | stdout | Output file path |
| `--format` | `caddyfile` | Output format: `caddyfile` or `json` |
| `--fragment` | false | Emit bare route content only (no server block); use for `/deploy` |
| `--cloud-run` | false | Emit Cloud Run global options block and server directives |
| `--skip-policy <name>` | none | Drop the named policy when the gateway has no module for its type; repeatable. Security policy types (OAuthV2, VerifyAPIKey, AccessControl, threat protection and similar) can't be skipped. Skipped policies are listed in a `# skipped:` comment |

Transpile fails, listing every problem, rather than drop anything it can't translate exactly: an unsupported policy, a Step naming no policy, two policies with one name, a flow condition it can't express, a step it can't run in its flow's phase, or a value Caddyfile can't carry. See [Transpiler pipeline](docs/dev/transpiler.md#failing-closed).

### `caddygee-cli merge`

Merges a directory of Caddyfile fragments into a complete Caddyfile.

| Flag | Default | Description |
|------|---------|-------------|
| `--input` | required | Directory containing `*.caddyfile` fragment files |
| `--output` | stdout | Output file path |
| `--cloud-run` | false | Wrap with Cloud Run global options block |

### `caddygee-cli deploy`

Deploys a directory of fragments to a caddygee `/deploy` endpoint. See [Deploying a proxy](docs/deploying-a-proxy.md#3-deploy) for which token option to use where.

| Flag | Default | Description |
|------|---------|-------------|
| `--url` | required | The `/deploy` endpoint URL. Must be `https://` unless `--insecure` |
| `--dir` | required | Directory of `<name>.caddyfile` fragments; `<name>` is the service name |
| `--audience` | required without `--token-file` | Must equal the server's `CADDYGEE_AUDIENCE` |
| `--changed-only` | false | Skip fragments identical to the stored copy |
| `--prune` | false | Remove stored fragments for the caller's project that aren't in `--dir` |
| `--dry-run` | false | Print what would change without changing it |
| `--impersonate-service-account` | — | Mint the token by impersonating this service account |
| `--token-file` | — | Read a pre-minted token from a file, or `-` for stdin |
| `--insecure` | false | Allow `http://`, for local testing |

### `caddygee-cli consumers`

Manages API products, apps and keys from a consumers file in each proxy folder. `validate` checks the files offline; `sync` applies them to one project's Firestore and Secret Manager. Keep one file per environment and pass its name with `--file`. See [API keys](docs/api-keys.md).

| Flag (`sync`) | Default | Description |
|------|---------|-------------|
| `--dir` | required | Directory of proxy folders, each `<api>/apiproxy` with an optional consumers file |
| `--file` | `consumers.yaml` | The consumers file name read from each proxy folder, e.g. `consumers-prod.yaml`. `validate` takes it too |
| `--project` | required | Project with caddygee's Firestore database and the key secrets |
| `--database` | `(default)` | Must match caddygee's `FIRESTORE_DATABASE_ID` |
| `--secret-location` | required | Region new key secrets are replicated to |
| `--prune` | false | Remove apps, keys, secrets and products it created that no file asks for |
| `--dry-run` | false | Print the changes without making them |

## Deploy Endpoint

Services push fragments to caddygee with `caddygee-cli deploy`, which mints an OIDC ID token and calls `/deploy` for each fragment:

```bash
caddygee-cli deploy --url $CADDYGEE_URL/deploy --audience $CADDYGEE_URL \
  --impersonate-service-account <caller-sa> --dir fragments --changed-only
```

`/deploy` accepts `POST` (create or replace), `DELETE` (remove) and `GET` (list the caller's fragments with their SHA-256). See [Deploying a proxy](docs/deploying-a-proxy.md) for calling it directly.

The caller's service account must have `roles/run.invoker` on the caddygee Cloud Run service. The project ID is extracted from the token's `email` claim to namespace fragments in GCS: `gs://$CONFIG_BUCKET/$project_id/my-api.caddyfile`.

### Environment variables (caddygee-server)

| Variable | Default | Description |
|----------|---------|-------------|
| `CONFIG_BUCKET` | — | GCS bucket name for fragment storage (required for `/deploy`) |
| `CADDYGEE_AUDIENCE` | — | Expected OIDC token audience — must match the public service URL (required for `/deploy`) |
| `CADDYGEE_ALLOWED_CALLERS` | — | Comma- or space-separated service account emails allowed to call `/deploy` (required for `/deploy`). Unset or empty, every caller is rejected |
| `DEPLOY_PORT` | `9090` | Port the deploy server listens on, on 127.0.0.1 only. Caddy forwards `/deploy` to it |
| `LISTEN_ADDRESS` | `:8080` | Caddy bind address, passed to the fragment merger |
| `ENVIRONMENT_NAME` | — | Apigee environment name (`preview`, `preprod`, `prod`); controls which `when` branches execute |
| `TRUSTED_PROXIES` | GCP LB ranges | Space-separated CIDR ranges for `trusted_proxies` in the global options block |
| `CADDY_ADMIN` | `unix//tmp/caddygee-admin.sock` | Caddy admin API address for hot-reload. Keep it on a Unix socket: on TCP loopback, anything that can make the gateway call localhost can rewrite the config |
| `CADDYGEE_PATH_OWNERS` | — | Path prefixes assigned to projects (`project=/prefix,...`); see [Path ownership](docs/deploying-a-proxy.md#path-ownership) |
| `CADDYFILE_PATH` | `/etc/caddy/Caddyfile` | Path caddygee-server writes the merged Caddyfile to |
| `DEBUG_SIGNING_KEY` | — | If set, enables HMAC-signed debug tokens; issue tokens via `POST /debug-token` on the deploy server |
| `CADDYGEE_ADMIN_CALLERS` | — | Comma-separated emails of operators who may manage any project's developers, apps and products, and issue debug tokens. Other callers of those endpoints must be service accounts in `CADDYGEE_ALLOWED_CALLERS`, and manage only their own project. With both empty, nobody can |
| `DEBUG_ALLOWED_EMAIL` | — | Optional: if set, only this OIDC email may call `/debug-token` and `/debug-token/revoke` |
| `DEBUG_BLOCKLIST` | — | Comma-separated token IDs to revoke at startup (env-var fallback when Firestore is not configured) |
| `FIRESTORE_PROJECT_ID` | Detected from metadata server | Project for the `firestore_app` global option in the merged Caddyfile, so `verify_api_key`, `quota` and `kvm` use Firestore. Must be a bare GCP project ID; any other value is ignored with a warning. See [Firestore Integration](#firestore-integration) |
| `FIRESTORE_DATABASE_ID` | `(default)` | Firestore database for `firestore_app` |

> **Note:** Cloud Run automatically injects `PORT` — do not set it manually. Caddy listens on `LISTEN_ADDRESS` (`:8080`), not `PORT`.

## Supported Apigee Policies

See [`docs/policies.md`](docs/policies.md) for full reference. See also [`docs/deploying-a-proxy.md`](docs/deploying-a-proxy.md), [`docs/infrastructure.md`](docs/infrastructure.md), and [`docs/troubleshooting.md`](docs/troubleshooting.md).

| Directive | Apigee equivalent | Status |
|-----------|------------------|--------|
| `flow_state` | Flow initialisation | Implemented |
| `when` | Step-level `<Condition>` | Implemented |
| `assign_message` | `AssignMessage` | Implemented |
| `raise_fault` | `RaiseFault` | Implemented |
| `google_auth` | `<Authentication><GoogleIDToken>`, with `<HeaderName>` | Implemented |
| `verify_jwt` | `VerifyJWT` | Implemented |
| `js_callout` | `Javascript` | Implemented |
| `service_callout` | `ServiceCallout` | Implemented |
| `spike_arrest` | `SpikeArrest` | Implemented |
| `cors` | `CORS` | Implemented |
| `verify_api_key` | `VerifyAPIKey` | Enforced via Firestore; fail-closed (503) without Firestore unless `passthrough` is set |
| `extract_vars` | `ExtractVariables` | Implemented |
| `quota` | `Quota` | Distributed via Firestore; in-memory fallback |
| `kvm` | `KeyValueMapOperations` | Live Firestore reads with TTL cache; static fallback |

## Firestore Integration

Several modules use Cloud Firestore for distributed state. Enable it with the `firestore_app` global option:

```caddyfile
{
    firestore_app {
        project_id  my-gcp-project
        database_id (default)   # optional
    }
}
```

On a deployed caddygee you don't write this block yourself. caddygee-server adds it to the merged Caddyfile on cold start and on every `/deploy`. It uses `FIRESTORE_PROJECT_ID`, or the project detected from the Cloud Run metadata server when that is unset. The caddygee service account needs `roles/datastore.user` on that project.

| Module | Without Firestore | With Firestore |
|--------|------------------|----------------|
| `verify_api_key` | Fail-closed: every request gets 503. Add the `passthrough` subdirective to let requests through instead | Enforces — resolves key → app → product (`api_keys`, `apps`, `api_products`) |
| `quota` | In-memory per-process counter | Distributed atomic counter in `quotas` collection |
| `kvm` | Static baked-in values | Live values fetched from `kvm` collection (TTL from `<ExpiryTimeInSecs>`) |
| `flow_state` (debug blocklist) | Falls back to `DEBUG_BLOCKLIST` env var | Revoked token IDs stored in `debug_blocklist` collection; checked with 30s cache |

### Required Firestore collections

`verify_api_key` reads three collections. The raw key is never stored; its SHA-256 hex digest is the document ID.

**`api_keys/{sha256(key)}`** — lookup index from key to app:
```json
{ "app_id": "a1b2c3d4e5f60708", "enabled": true }
```

**`apps/{app_id}`** — must have `status: "approved"`:
```json
{ "name": "my-app", "developer_id": "jane-example-com", "status": "approved", "product_ids": ["my-product"] }
```

**`api_products/{product_id}`** — `project` must be the project that deployed the route, and `base_paths` must list the proxy's base path exactly. Empty `base_paths` and `/` cover nothing; set `"project_wide": true` to cover every route of the product's project. Quota fields feed the `quota` policy:
```json
{ "name": "my-product", "project": "my-project", "base_paths": ["/orders"], "quota_limit": 200, "quota_interval": 1, "quota_timeunit": "minute" }
```

`POST` and `PUT /products` reject empty or `/` `base_paths` unless `project_wide` is `true`.

caddygee-server's `/developers`, `/apps` and `/products` endpoints write these documents (see `cmd/caddygee-server/apikeys.go`). Each record belongs to a project. A service account in `CADDYGEE_ALLOWED_CALLERS` manages only its own project's records, and gets 404 for another's. An operator in `CADDYGEE_ADMIN_CALLERS` names the project with a `project` field. The deploy server listens on `127.0.0.1` only, and Caddy forwards just `/deploy` to it, so these endpoints and `/debug-token` are reachable only from inside the container.

**`kvm/{project}__{map_name}`** — field names must match `Get.assignTo` values from the Apigee XML:
```json
{ "getAuthApiBaseUrl": "auth.example.com" }
```

**`quotas/`** — auto-created by the quota module; no manual setup needed.

The caddygee Cloud Run service account needs `roles/datastore.user` on the GCP project.

## Debug Logging

Debug tokens are HMAC-signed and tied to the issuer's GCP identity — they do not need to be stored. Set `DEBUG_SIGNING_KEY` to a secret value on the caddygee instance, then issue a personal token via the deploy server:

```bash
# Obtain an OIDC token for the caddygee audience (same as /deploy)
OIDC_TOKEN=$(gcloud auth print-identity-token --audiences=$CADDYGEE_AUDIENCE)

# Issue a debug token (valid for your GCP identity, lifetime until revoked)
TOKEN=$(curl -s -X POST https://<deploy-server>/debug-token \
  -H "Authorization: Bearer $OIDC_TOKEN")
```

Include the token in any request to activate verbose per-handler logs for that request only:

```bash
curl -H "X-Apigee-Debug: $TOKEN" https://<api>/some/route
# or: curl "https://<api>/some/route?_debug=$TOKEN"
```

Log lines include `debug_id` and `debug_sub` fields so all entries for a session are easily correlated.

To revoke a token (e.g. if it leaks into production):

```bash
ID=$(echo $TOKEN | cut -d. -f1)
curl -s -X POST https://<deploy-server>/debug-token/revoke \
  -H "Authorization: Bearer $OIDC_TOKEN" \
  -d "id=$ID"
```

Revocation is stored in Firestore (`debug_blocklist` collection) and propagates within 30 seconds. If Firestore is not configured, use `DEBUG_BLOCKLIST=<id>,...` and restart.

If `DEBUG_SIGNING_KEY` is unset, debug logging is entirely disabled.

## Architecture Notes

- **`route` blocks** are used instead of `handle` blocks because apigeecompat directives are not registered in Caddy's directive ordering system.
- **Matcher names** are prefixed with a slug derived from the proxy base path (e.g. `/profile-api/v2` → `profile_api_v2_`) to avoid collisions when merging multiple proxy bundles.
- **`environment.name`** is seeded from `ENVIRONMENT_NAME` at provision time by `flow_state`, allowing `when` to route to environment-specific Cloud Run targets at request time.
- **`google_auth`** uses Application Default Credentials to fetch a Google OIDC ID Token. The token source is created on the first request, so `caddy validate` and the `/deploy` gates need no credentials. Serving requests needs a service account: user credentials fail at the first request.
- **KVM live mode**: Firestore document fields must use the `Get.assignTo` variable names (e.g. `getAuthApiBaseUrl`), not the KVM key names (e.g. `authApiBaseUrl`).

## Docker

```bash
make docker-build   # builds caddygee:dev
make docker-run     # runs locally on port 8080 with ENVIRONMENT_NAME=preview
make cloud-build    # submits to Cloud Build (requires PROJECT_ID=...)
```

The Docker image is a multi-stage build that produces all three binaries. The entrypoint fetches GCS fragments on cold start, merges them into a Caddyfile, and starts Caddy. The deploy server runs alongside, handling hot-reload requests.

Each push to `master` runs the full CI suite, including the security tests. Only if it passes is the commit tagged and the image published to `ghcr.io/silvercory/caddygee`, under its version (`0.10.0`, `0.10`, `0`). There is no `latest` tag: deploy by version or digest. Each image carries an SBOM and a signed build attestation, which `gh attestation verify oci://ghcr.io/silvercory/caddygee:<version> --owner SilverCory` checks. See [Releases](https://github.com/SilverCory/caddygee/releases).

## Directory Structure

```
caddygee/
├── cmd/
│   ├── caddy/            # Custom Caddy binary entrypoint
│   ├── caddygee/         # Transpiler CLI (transpile, merge commands)
│   └── caddygee-server/  # Deploy endpoint server
├── docs/
│   └── policies.md       # Policy module reference
├── internal/
│   ├── apigee/           # Apigee XML parser and type definitions
│   ├── condition/        # Apigee condition parser and Caddy matcher translator
│   └── transpiler/       # Apigee XML → CaddyConfig mapper and emitters
├── modules/
│   └── apigeecompat/     # Caddy handler modules (one per Apigee policy type)
├── .github/workflows/    # CI and release workflows
├── Dockerfile
├── entrypoint.sh
├── Makefile
└── go.mod
```

## License

[WTFPL v2](LICENSE).
