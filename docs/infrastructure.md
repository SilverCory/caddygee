# caddygee Infrastructure

This document describes the GCP infrastructure for a caddygee deployment and how to manage it.

## Deployed resources

A full caddygee deployment provisions the following resources (all defined in `terraform/`):

| Resource | Notes |
|----------|-------|
| Cloud Run service | Serves the public gateway URL |
| GCS bucket | Caddyfile fragment store (`<project-id>-caddygee-config`) |
| Firestore database | Quota, KVM, and API key state |
| Service account | Cloud Run identity (`caddygee-sa@<project>.iam.gserviceaccount.com`) |
| Global LB IP | Static external IP — DNS A record target |
| Managed SSL certificate | Provisioned for the configured domain |
| Serverless NEG + backend | Wires Cloud Run to the load balancer |

## Architecture

```
Internet
    │
    ▼
Global HTTP(S) Load Balancer (static IP)
    │ :80  → HTTP→HTTPS redirect
    │ :443 → HTTPS
    ▼
Managed SSL certificate (your domain)
    ▼
URL map → Backend service (HTTPS)
    ▼
Serverless NEG
    ▼
Cloud Run: caddygee
    ├── :8080  Caddy (proxy routes + /health + /deploy forwarded to :9090)
    └── :9090  caddygee-server (deploy endpoint, internal only)
```

### Request paths the gateway rejects

Caddy's `path` matcher decodes and cleans the request path, while `uri strip_prefix`, `verify_api_key` and upstreams see the raw or decoded form. So that every step works on the same path, the gateway answers `400` before any route runs when the path can be read more than one way.

| Rejected in the path (not the query string) | Example |
|---|---|
| Encoded slash, backslash or dot: `%2f`, `%5c`, `%2e`, any case | `/orders/..%2fpayments` |
| Backslash or a control character, including encoded ones like `%00` | `/orders/..\payments` |
| `.` or `..` segments | `/orders/./list`, `/orders/x/../list` |
| Empty segments | `//orders/list`, `/orders//list` |

Other percent-encoding, such as `%20` for a space, works as before. A trailing slash is allowed.

### Outbound connections from tenant routes

The gateway's Caddy binary runs with the `caddygee` config adapter (`caddy run --adapter caddygee`). It adapts the Caddyfile as usual, then gives every `reverse_proxy` a guarded transport. The only exception is the gateway's own top-level `/deploy` route to the deploy server. `service_callout` and `verify_jwt` JWKS fetches use the same guard.

The guard checks each address when Caddy connects, after DNS. A hostname that resolved to an external address at deploy time, or didn't resolve at all, still can't reach an internal one later. The guard refuses these:

| Refused | Ranges |
|---|---|
| Loopback and "this network" | `127.0.0.0/8`, `0.0.0.0/8`, `::1`, `::` |
| Link-local, including the metadata server | `169.254.0.0/16`, `fe80::/10` |
| Private and unique local | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `fc00::/7` |
| Carrier-grade NAT, benchmarking, IETF and reserved | `100.64.0.0/10`, `198.18.0.0/15`, `192.0.0.0/24`, `240.0.0.0/4` |
| Multicast | `224.0.0.0/4`, `ff00::/8` |
| IPv6 forms that embed an IPv4 address | IPv4-mapped (checked as IPv4), `::/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32` |
| Anything other than TCP | Unix sockets, UDP |

The guarded transport ignores `HTTP_PROXY` and `HTTPS_PROXY`, since a proxy would connect to the upstream where the guard can't see it. It refuses to load with resolvers, forward proxies, `local_address`, `proxy_protocol`, `read_timeout`, `write_timeout`, HTTP/3 or a placeholder in the TLS server name. It is also the only place `google_auth`'s ID token is added to a request, and only for the audience's host over verified TLS (see [`google_auth`](policies.md#google_auth)). Running Caddy with the plain `caddyfile` adapter leaves tenant upstreams unguarded and sends no `google_auth` token, so the image's entrypoint and the deploy server always use `caddygee`.

`CADDYGEE_TEST_ALLOW_LOOPBACK_UPSTREAMS=1` lets tenant routes reach loopback ports other than `DEPLOY_PORT` and the `CADDY_ADMIN` port. It exists for the integration tests, whose upstreams run on 127.0.0.1. On Cloud Run (when `K_SERVICE` is set) the deploy server refuses to start with it, and Caddy refuses any config with a tenant upstream, callout or JWKS URL.

### Front end requirements

Caddy accepts a request that carries both `Content-Length` and `Transfer-Encoding: chunked`, frames it by the chunked encoding and keeps the connection open (RFC 9112 section 6.3 says it should close it). Behind Google's front end this is harmless. Don't expose caddygee directly, or behind another proxy, unless that proxy rejects or normalises such requests; otherwise a client can smuggle a second request past it.

## Environment variables (Cloud Run)

| Variable | Default | Purpose |
|----------|---------|---------|
| `DEPLOY_PORT` | `9090` | Port for the deploy server, on 127.0.0.1 only (Caddy proxies `/deploy` here) |
| `CONFIG_BUCKET` | — | GCS bucket name for fragment storage |
| `ENVIRONMENT_NAME` | — | Active Apigee environment — controls `when` routing (`preview`, `preprod`, `prod`) |
| `CADDYGEE_AUDIENCE` | — | OIDC token audience for `/deploy` auth — must match the public service URL |
| `LISTEN_ADDRESS` | `:8080` | Caddy bind address |
| `TRUSTED_PROXIES` | GCP LB ranges | Space-separated CIDRs written into the global options block |
| `FIRESTORE_PROJECT_ID` | Detected from metadata server | Adds a `firestore_app` block for this project to the global options, enabling Firestore for `verify_api_key`, `quota` and `kvm`. The admin API and debug-token blocklist use the same project and database. Without it `verify_api_key` returns 503 and the admin API is disabled. The service account needs `roles/datastore.user` |
| `FIRESTORE_DATABASE_ID` | `(default)` | Firestore database for `firestore_app` |
| `CADDYGEE_ALLOWED_CALLERS` | Nobody | Comma-separated service account emails allowed to call `/deploy`. Required: unset or empty, `/deploy` rejects every caller with `401`, and the server logs a warning at startup |
| `CADDYGEE_PATH_OWNERS` | First project to use a prefix or audience owns it | Path prefixes and ID token audiences assigned to projects, as `project=/prefix,project=https://service-url`. Only the assigned project can route an assigned prefix (or anything under it) or have the gateway mint tokens for an assigned audience. Set it for the prefixes and services that matter, so no other project can claim them first |
| `CADDYGEE_ADMIN_CALLERS` | Nobody | Operators who may manage any project's developers, apps and products through the admin API, and issue debug tokens. Service accounts in `CADDYGEE_ALLOWED_CALLERS` may manage only their own project's |
| `CONFIG_SYNC_INTERVAL` | `30s` | How often each instance checks the bucket and reloads if fragments changed. `/deploy` reloads only the instance that serves it; this is how the rest catch up. `0` disables it |
| `COLD_START_TIMEOUT` | `20s` | How long a new instance checks the stored fragments before it starts Caddy without them. See [Cold start](#cold-start) |

> `PORT` is injected automatically by Cloud Run and must not be set manually.

## Cold start

A new instance checks every stored fragment against the fragment policy and path ownership, a few at a time, then starts Caddy with the ones that pass. Caddy never serves a fragment that hasn't been checked.

| Checks finish | Caddy starts with | `/health` | Tenant routes | `/deploy` |
|---|---|---|---|---|
| Within `COLD_START_TIMEOUT` | Every fragment that passed | `200` | Served | Served |
| Later | The starting config, then every fragment that passed once they're checked | `503` until loaded, then `200` | `503 starting` with `Retry-After: 5` until loaded | Served |

The server logs `checking the stored fragments is taking longer than COLD_START_TIMEOUT` when an instance starts on the starting config, and `cold start: loaded the checked fragments` when it switches. Cloud Run's default startup probe only checks that port 8080 accepts connections, so it sends requests to an instance still on the starting config. To keep requests away until the fragments are loaded, configure an HTTP startup probe on `/health`.

`entrypoint.sh` waits for the Caddyfile for as long as caddygee-server runs, and exits if the server exits first.

A sync lists, reads and checks fragments without blocking `/deploy` on the instance. It loads the result only if no deploy reloaded Caddy meanwhile; otherwise the next sync starts again from the bucket.

### Work limits

| Limit | Value | Why |
|---|---|---|
| `caddy adapt` and `caddy validate` processes at once, per instance | 4 | Deploys, syncs and cold start share them, so a burst of deploys can't exhaust a small instance's memory |
| Time for one `caddy` run | 30 s | A run that times out or is killed gives no verdict. The deploy fails with `500`, and a sync or cold start keeps the current config and retries, rather than dropping the fragment and freeing its paths |
| Validations to find fragments that stop the merged config loading | About 2 × log2(fragments) per broken fragment | The server halves the set instead of adding fragments one at a time, and reuses the result until the served fragments change |
| Fragment size | 1 MiB, 20,000 tokens, 200 top-level routes, 100 upstreams | See [Fragment policy](deploying-a-proxy.md#fragment-policy). Stored fragments over the limits are left out, like any other fragment the policy rejects |

## Terraform

All infrastructure is defined in `terraform/`. Variables are in `terraform/terraform.tfvars`.

```bash
# Plan
NIXPKGS_ALLOW_UNFREE=1 nix-shell -p terraform --impure --run \
  "terraform -chdir=terraform plan"

# Apply
NIXPKGS_ALLOW_UNFREE=1 nix-shell -p terraform --impure --run \
  "terraform -chdir=terraform apply -auto-approve"
```

### Key variables (`terraform/terraform.tfvars`)

| Variable | Description |
|----------|-------------|
| `project_id` | GCP project to deploy into |
| `region` | GCP region (e.g. `europe-west2`) |
| `image` | Docker image to run, by version or digest (e.g. `ghcr.io/silvercory/caddygee:0.10.0`). There is no `latest` tag |
| `domain` | Public domain for the load balancer and `CADDYGEE_AUDIENCE` |
| `environment_name` | Value of `ENVIRONMENT_NAME` injected into the container |

### Changing the Cloud Run image

Update `image` in `terraform.tfvars` and apply. Cloud Run creates a new revision and shifts traffic automatically.

### Changing the active environment

Update `environment_name` in `terraform.tfvars` and apply. All `when environment.name = "..."` conditions in loaded fragments will route accordingly on the next request.

## GCS fragment store

Fragments are stored at `gs://<bucket>/<project-id>/<service-name>.caddyfile`.

```bash
# List all stored fragments
gcloud storage ls -r gs://<config-bucket>/

# View a specific fragment
gcloud storage cat gs://<config-bucket>/<project-id>/my-api.caddyfile

# Delete a fragment
gcloud storage rm gs://<config-bucket>/<project-id>/my-api.caddyfile
```

Every instance checks the bucket every `CONFIG_SYNC_INTERVAL` and reloads when a fragment is added, changed or removed, so editing the bucket directly takes effect without a restart.

A stored fragment Caddy can't load, for example one deployed before an upgrade made a module stricter, is left out with a `WARNING: not serving stored fragment` log line, and the rest are served. `caddygee-server check` lists such fragments as `DROPPED`. It keeps its paths, so no other project can claim them until it is fixed or deleted.

`/deploy` holds `gs://<config-bucket>/caddygee-deploy.lock` from reading the bucket until the fragment is stored, so deploys handled by different instances run one at a time. A deploy waits up to 60 seconds for the lock and then answers `503`. A lock older than 2 minutes is treated as left by a dead instance and removed. Don't create an object with that name. To force a full rebuild anyway, trigger a new revision:

```bash
gcloud run services update caddygee \
  --region=<region> \
  --project=<caddygee-project> \
  --update-env-vars=_RESTART=$(date +%s)
```

### Path ownership records

Each fragment object carries a custom metadata key, `caddygee-claimed-at`, recording when its project first claimed each of its paths and ID token audiences. It is a JSON object of claim → Unix nanoseconds, for example `{"/orders":1765584000000000000,"https://svc.example.com":1765584000000000000}`. Only the deploy server writes it. Ownership is decided from it, never from the object's `timeCreated`, which GCS resets on every overwrite.

| Event | Recorded claim time |
|---|---|
| A path or audience the project already claims in a stored fragment that passes the fragment policy | Kept from the earliest such fragment |
| A new path or audience | Now, or just after the newest time in the bucket if that is later, so a new claim is always the newest even if an instance's clock is behind |
| An object without the key, written before claim times were recorded | Its `timeCreated`, the order earlier releases used, so upgrading doesn't change which fragment serves a path. Its next redeploy records that time |
| Unreadable metadata | Its `timeCreated`, with a warning in the log |

At cold start and on each sync, every claim goes to the project with the oldest claim on it, with ties going to the object name. A fragment is served only if its project owns everything it claims. A fragment written to the bucket directly, for example with `gcloud storage cp`, has no key and is dated by its new `timeCreated`, so it loses every path another project already claims. Deploy through `/deploy` instead.

## Migrating existing data

API products, apps and KVM maps belong to the project whose routes use them, and the gateway rejects data with no project. An app or product without one stops its keys working, and a KVM map stored without a project isn't found. A product must also list its proxies' base paths exactly: empty `base_paths` and `/`, which once covered every proxy, now cover nothing. Before deploying a version with project scoping or exact base paths, run `caddygee-server migrate` against the gateway's Firestore project.

1. List what needs a project or a base path. Nothing is changed:

   ```bash
   docker run --rm -e FIRESTORE_PROJECT_ID=<caddygee-project> \
     -e GOOGLE_APPLICATION_CREDENTIALS=/adc.json \
     -v "$HOME/.config/gcloud/application_default_credentials.json:/adc.json:ro" \
     --entrypoint caddygee-server ghcr.io/silvercory/caddygee:<version> migrate
   ```

   `NEEDS BASE PATH` lines name products with empty or `/` base paths. Give each its proxies' base paths with `PUT /products/<id>`, or mark it `project-wide` in the mapping file if it should cover every route of its project.

2. Write a mapping file naming the project that owns each product and KVM map, and any product to make project-wide:

   ```text
   # kind         name       project
   product        orders     orders-project
   project-wide   partners
   kvm            config     orders-project
   ```

3. Check what it would change with `migrate --mapping /mapping` (mount the file), then apply it with `migrate --mapping /mapping --apply`.

| Data | What `--apply` does |
|---|---|
| Product in a `product` line | Sets its `project` |
| Product in a `project-wide` line, whose base paths cover nothing | Sets `project_wide: true`. It still only covers routes of its own `project` |
| App | Sets its `project` when all its products belong to one project; otherwise reports it |
| KVM map in the mapping | Copies `kvm/<map>` to `kvm/<project>__<map>`, leaving the original |

`migrate` exits `0` when nothing is left, `1` when something still needs a project or a base path, and `2` when it couldn't run. Products and apps created through the admin API get their project from the caller's service account, or from a `project` field when an operator calls it with a user account.

## Checking service health

```bash
# HTTP health check
curl -sS https://<your-domain>/health

# Cloud Run service status
gcloud run services describe caddygee \
  --region=<region> \
  --project=<caddygee-project> \
  --format='value(status.conditions[0].type,status.conditions[0].status)'

# Recent logs
gcloud run services logs read caddygee \
  --region=<region> \
  --project=<caddygee-project> \
  --limit=50

# SSL cert status (PROVISIONING → ACTIVE)
gcloud compute ssl-certificates describe caddygee-cert \
  --global \
  --format='value(managed.status,managed.domainStatus)'
```

### Access log

Every request writes one JSON line to stdout, with `"msg":"handled request"` and `"logger":"http.log.access"`. It replaces Caddy's own access log, which recorded every request header and the full query string, and with them every API key, bearer token and debug token clients sent.

The line has only these fields, so no credential can reach it unless a field is added for it:

| Field | Value |
|---|---|
| `method`, `host`, `path`, `proto` | The request line. `path` excludes the query string |
| `status`, `size`, `duration` | The response status, body size in bytes, and time taken in nanoseconds |
| `remote_ip`, `client_ip` | The connecting address, and the client address Caddy derives from `trusted_proxies` |
| `user_agent` | The `User-Agent` header |
| `project` | The project that owns the route, when a tenant route handled it |
| `error` | The handler error, if any |

The schema is the `accessLogEntry` struct in `modules/apigeecompat/access_log.go`, logged with [slog-schema](https://github.com/silvercory/slog-schema). Don't add a field for a header, query parameter or body.

## DNS

The load balancer IP is output by Terraform as `load_balancer_ip`. Create a DNS A record pointing your domain to this IP. It is managed outside Terraform.

The managed SSL cert will not activate until DNS resolves correctly to the load balancer IP. Provisioning typically takes 10–30 minutes after DNS propagates.

## Scaling

Cloud Run is configured with:
- **Min instances:** 0 (scales to zero when idle)
- **Max instances:** 10
- **CPU:** 1 vCPU, allocated only during requests (`cpu_idle = true`)
- **Memory:** 512 MiB
- **Startup CPU boost:** enabled

To change limits, update the `resources` block in `terraform/main.tf` and apply.
