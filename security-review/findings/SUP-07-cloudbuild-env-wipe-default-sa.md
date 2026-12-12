# SUP-07: cloudbuild.yaml deploy wipes the service's security env vars and runs as the default Cloud Build account

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Likely (read in code, not run) |
| Component | cloudbuild.yaml |
| Location | `cloudbuild.yaml:36-54`, `cloudbuild.yaml:22`, `cloudbuild.yaml:67-69` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | n/a (operator misconfiguration); anyone able to push the `:latest` tag (cache poisoning) |
| CWE | CWE-1188 Initialization of a Resource with an Insecure Default |
| Status | Open |

## Summary
The deploy step uses `gcloud run deploy ... --set-env-vars=ENVIRONMENT_NAME=...`. `--set-env-vars` replaces the service's whole environment. On an existing service, one Cloud Build run silently removes `CONFIG_BUCKET`, `CADDYGEE_AUDIENCE`, `CADDYGEE_ALLOWED_CALLERS`, `DEBUG_SIGNING_KEY`, `TRUSTED_PROXIES` and the rest. The build also runs under the default Cloud Build service account, which on older projects has Editor.

## Details
- `cloudbuild.yaml:53`: `--set-env-vars` (as opposed to `--update-env-vars`) clears every existing variable first. The resulting revision has no `CONFIG_BUCKET`, so caddygee-server starts in fallback mode: every route returns 503 and `/deploy` is disabled. That fails closed, so it's an availability problem. The risk is the recovery: an operator who re-adds only `CONFIG_BUCKET` and `CADDYGEE_AUDIENCE` gets the documented default of any service account can deploy (`main.go:82-85` logs only a warning).
- `cloudbuild.yaml` sets no `serviceAccount:`, so the build uses `<project-number>@cloudbuild.gserviceaccount.com`. Step 1 runs `go test ./...`, which executes repository code, including tests from any branch a trigger builds, with that account's metadata credentials. It also needs `iam.serviceAccountUser` on the runtime SA to deploy.
- `cloudbuild.yaml:22`: `--cache-from=${_IMAGE}:latest` reuses layers from whatever currently holds `:latest`. Anyone with write access to the Artifact Registry repo can seed layers into the next build.
- `cloudbuild.yaml:47` sets `--no-allow-unauthenticated`, while the documented architecture fronts the service with a public load balancer (`docs/infrastructure.md`). The two deployment paths disagree on who may invoke the service. Neither is insecure by itself, but the two configurations will drift.

## Reproduction
Not run, since it needs a GCP project. `--set-env-vars` semantics are from `gcloud run deploy --help`: "All existing environment variables will be removed first".

## Impact
Gateway outage on the next Cloud Build deploy. Possibly a weaker deploy allowlist after manual recovery. Build-time code runs with broad default credentials.

## Recommendation
- Use `--update-env-vars`, or better, deploy from a checked-in `service.yaml` (`gcloud run services replace`) that declares every variable, including `CADDYGEE_ALLOWED_CALLERS`.
- Make caddygee-server refuse to start, rather than warn, when `CONFIG_BUCKET` is set and `CADDYGEE_ALLOWED_CALLERS` is empty.
- Add `serviceAccount: projects/$PROJECT_ID/serviceAccounts/caddygee-build@...` with only `run.developer`, `artifactregistry.writer` and `iam.serviceAccountUser` on the runtime SA. Drop `--cache-from :latest`, or cache from a digest the build itself produced.
