# Troubleshooting

Common issues and how to fix them.

## `transpile` fails: "the gateway can't run this bundle as written"

| Field | Detail |
|---|---|
| Diagnosis | A Step runs a policy type with no gateway module, names a policy that doesn't exist, or a `Javascript` resource can't be read. The error lists each one |
| Check | The policy names and types in the error, against [Supported Apigee Policies](../README.md#supported-apigee-policies) |
| Fix | Fix typos in Step names. For a type with no security effect (for example `MessageLogging`, `StatisticsCollector`), rerun with `--skip-policy <name>`. Security types, `FlowCallout` and code callouts can't be skipped: remove the Step from the bundle or implement the policy another way |

---

## `transpile` fails: "condition ... can't be translated exactly"

| Field | Detail |
|---|---|
| Diagnosis | A flow `<Condition>` uses a variable or operator the translator can't express as a Caddy matcher, such as `request.content`, `client.ip`, a flow variable or a Java-only regex |
| Check | The reason after the condition in the error, against [Condition Translation](dev/transpiler.md#condition-translation-internalcondition) |
| Fix | Rewrite the condition with supported variables (`request.verb`, `proxy.pathsuffix`, `request.path`, `request.header.*`, `request.queryparam.*`), or move the check into a step condition. `environment.name` only works in step conditions and RouteRules |

---

## `transpile` fails: a policy field "contains {$" or "can't hold"

| Field | Detail |
|---|---|
| Diagnosis | A bundle value can't be written safely into the Caddyfile. Caddy replaces `{$VAR}` with its own environment variables before parsing, and has no escape for it |
| Check | The policy and field named in the error |
| Fix | Remove `{$` from the value. For a value with both a backtick and `\"`, change one of them |

---

## `/deploy` returns 503

**Cause:** The deploy endpoint is disabled. This happens when `CONFIG_BUCKET` or `CADDYGEE_AUDIENCE` is not set on the running container.

**Check:** Verify the Cloud Run env vars:
```bash
gcloud run services describe caddygee \
  --region=<region> \
  --project=<caddygee-project> \
  --format='yaml(spec.template.spec.containers[0].env)'
```

Both `CONFIG_BUCKET` and `CADDYGEE_AUDIENCE` must be present. If missing, update via Terraform and apply.

---

## Routes using `verify_api_key` return 503

The body is `{"fault":{"faultstring":"API key enforcement unavailable",...}}` for every request, with or without a key.

**Cause:** Caddy has no Firestore app configured, so `verify_api_key` fails closed. On a deployed caddygee this means caddygee-server couldn't resolve a project: `FIRESTORE_PROJECT_ID` is unset or invalid and the metadata server didn't answer. Its startup log says `firestore_app omitted`.

**Check:** Caddy logs `verify_api_key: Firestore not configured — fail-closed` when it loads the route, and `verify_api_key: Firestore enforcement enabled` once it's fixed. Set `FIRESTORE_PROJECT_ID` to the project holding the `api_keys`, `apps` and `api_products` collections, and make sure the caddygee service account has `roles/datastore.user` there. The new revision rebuilds the Caddyfile on cold start. Don't patch the live config through the admin API or `/load`: the next cold start or `/deploy` overwrites it.

---

## `/deploy` returns 401 Unauthorized

**Cause:** The OIDC token is missing, expired, or has the wrong audience, or the calling service account isn't in `CADDYGEE_ALLOWED_CALLERS`. With that variable unset or empty, every caller gets 401, and caddygee-server logs `CADDYGEE_ALLOWED_CALLERS is not set` at startup.

**Check the allowlist:** The server log line `deploy auth failed: caller "<email>" not in CADDYGEE_ALLOWED_CALLERS` names the caller. Add that email to `CADDYGEE_ALLOWED_CALLERS` on the Cloud Run service.

**Check the audience:** The token must be minted for exactly the value of `CADDYGEE_AUDIENCE` on the running service (no trailing slash):
```bash
gcloud auth print-identity-token \
  --impersonate-service-account=<sa>@<project>.iam.gserviceaccount.com \
  --audiences="https://gateway.example.com"
```

**Check SA impersonation:** If you get `PERMISSION_DENIED: Failed to impersonate`, your user account needs `roles/iam.serviceAccountTokenCreator` on the service account:
```bash
gcloud iam service-accounts add-iam-policy-binding \
  <sa>@<project>.iam.gserviceaccount.com \
  --member="user:<your-email>" \
  --role="roles/iam.serviceAccountTokenCreator" \
  --project=<project>
```

IAM changes take 1–2 minutes to propagate.

---

## Container fails startup probe (exit 1)

Check the Cloud Run logs for the specific error:
```bash
gcloud logging read \
  'resource.type=cloud_run_revision AND resource.labels.service_name=caddygee AND jsonPayload.level=error' \
  --project=<caddygee-project> \
  --limit=5 \
  --format=json | python3 -c \
  'import json,sys; [print(l["jsonPayload"]["msg"]) for l in json.load(sys.stdin) if "jsonPayload" in l]'
```

### `failed to decode PEM block`

**Cause:** A `verify_jwt` fragment has a `public_key` with literal `\n` escape sequences instead of real newlines. This happens when a fragment was generated by an older version of the transpiler or hand-edited incorrectly.

**Fix:** Re-transpile with the current CLI (which uses backtick quoting), or manually fix the fragment. See [Fragment encoding notes](deploying-a-proxy.md#fragment-encoding-notes).

### `SyntaxError: ... Unexpected token ILLEGAL`

**Cause:** Same root cause — a `js_callout source` field has `\n` escape sequences instead of real newlines.

**Fix:** Re-transpile with the current CLI or fix the fragment manually.

### `loading module 'subroute': provision ...`

Caddy failed to provision the merged config. The full error in `jsonPayload.msg` will identify the exact module and route. Common causes:
- Invalid JWKS URI that doesn't resolve
- Missing required subdirective in a handler block
- Fragment left over from an old transpiler version with incompatible syntax

---

## `no routes configured` response from the gateway

**Cause:** caddygee-server couldn't read the bucket on cold start (logs say `cold-start merge failed`), so Caddy started on its fallback config. An empty bucket doesn't cause this; it starts with no routes but still serves `/deploy`.

**Fix:** The sync loop retries every `CONFIG_SYNC_INTERVAL` and loads the bucket once it's readable. If it keeps failing (`config sync failed` in the logs), check that the caddygee service account has `roles/storage.objectAdmin` on the config bucket.

---

## `starting` responses with 503, or `/health` returns 503

**Cause:** A new instance took longer than `COLD_START_TIMEOUT` to check the stored fragments, so Caddy started without tenant routes (logs say `checking the stored fragments is taking longer than COLD_START_TIMEOUT`). It loads them once the checks finish and logs `cold start: loaded the checked fragments`. See [Cold start](infrastructure.md#cold-start).

**Fix:** Usually none; it clears on its own. If it lasts, look for `loading the checked fragments failed` in the logs. Configure an HTTP startup probe on `/health` so Cloud Run doesn't send requests to the instance meanwhile.

---

## Requests return 400 with an empty body

**Cause:** The request path contains an encoded slash, backslash or dot (`%2f`, `%5c`, `%2e`), a backslash, a control character, `.` or `..` segments, or `//`. The gateway rejects these before any route runs; see [Request paths the gateway rejects](infrastructure.md#request-paths-the-gateway-rejects).

**Fix:** Have the client send the normalised path. Put values that need `/` or `.` encoded in the query string, where they are allowed.

---

## `/deploy` path not reaching the deploy server

**Symptom:** A `POST /deploy` returns an unexpected response from Caddy rather than a deploy-specific status.

**Cause:** The Caddyfile running on the instance does not include `handle /deploy { reverse_proxy 127.0.0.1:<DEPLOY_PORT> }`. This directive is included automatically when using `caddygee merge --cloud-run` but would be absent in a manually constructed or outdated Caddyfile.

**Fix:** Regenerate the Caddyfile using `caddygee merge --cloud-run`, upload to GCS, then restart.

---

## SSL certificate stuck in PROVISIONING

**Cause:** The DNS record for the domain does not yet point to the load balancer IP, or DNS has not propagated.

**Check:**
```bash
# Check cert status
gcloud compute ssl-certificates describe caddygee-cert \
  --global \
  --format='value(managed.status,managed.domainStatus)'

# Check DNS resolution (should return your LB IP)
dig <your-domain> A +short
```

The cert activates automatically once DNS resolves to the load balancer IP. Allow up to 30 minutes after DNS propagation.

---

## Terraform apply fails with 403 on Firestore

**Cause:** The authenticated account lacks `datastore.databases.create` permission.

**Fix:** Create the Firestore database manually then import it into Terraform state:
```bash
gcloud firestore databases create \
  --location=<region> \
  --project=<caddygee-project>

terraform import google_firestore_database.default \
  'projects/<caddygee-project>/databases/(default)'
```

---

## `PORT` env var rejected by Cloud Run

**Symptom:** `terraform apply` fails with `The following reserved env names were provided: PORT`.

**Cause:** Cloud Run injects `PORT` automatically — it cannot be set manually.

**Fix:** Remove the `PORT` env var from the Terraform resource. Caddy listens on `LISTEN_ADDRESS` (`:8080`), not `PORT`.

---

## Checking what config Caddy is currently running

```bash
# The Caddy admin API is on localhost:2019 inside the container.
# Use Cloud Run proxy to reach it locally:
gcloud run services proxy caddygee \
  --region=<region> \
  --project=<caddygee-project> \
  --port=2019

# In another terminal:
curl http://localhost:2019/config/ | python3 -m json.tool | head -100
```
