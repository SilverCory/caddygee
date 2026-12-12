# SUP-08: Local dev targets copy the whole gcloud config and untracked credential files into containers

| Field | Detail |
|---|---|
| Severity | Informational |
| Confidence | Likely (read in code, not run) |
| Component | Makefile, Dockerfile.test, Dockerfile.test.dockerignore |
| Location | `Makefile:43-49`, `Dockerfile.test:21`, `Dockerfile.test.dockerignore:1-17`, `.gitignore:14-17` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | code running in the local container (fragment, bundle JavaScript, test code) |
| CWE | CWE-522 Insufficiently Protected Credentials |
| Status | Open |

## Summary
`make docker-run` mounts the developer's entire `~/.config/gcloud` into the gateway container. That directory holds refresh tokens for every account the developer has signed in with, not just application-default credentials. `Dockerfile.test` does `COPY . .`, and its ignore file doesn't exclude the `*.json` files that `.gitignore` treats as credentials, so service account keys in the repo root are baked into the test image layers.

## Details
- `Makefile:48`: `--volume $(HOME)/.config/gcloud:/home/caddy/.config/gcloud:ro` exposes `credentials.db`, `access_tokens.db`, `legacy_credentials/` and `application_default_credentials.json`. Read-only still allows reading them. The gateway runs bundle JavaScript and arbitrary fragments, and any SSRF or code path that reads files or calls metadata-style endpoints can reach the developer's credentials.
- `.gitignore:16` ignores `*.json` under the comment "Environment / credentials", which signals that key files are expected in the working tree. `Dockerfile.test.dockerignore` excludes only `.env`, `*.local`, `.git/`, build outputs and `terraform/`. Repo-root `*.json`, `.idea/`, `.claude/`, `security-review/` and the root `Caddyfile` all go into the image. CI uses a clean checkout, so this only affects local `make test-integration`, and that image isn't pushed.
- `.gitignore` itself is adequate for the root binaries: `/caddy` and `/caddygee-server` are ignored, and `git check-ignore` confirms both. Neither is tracked. No secrets were found in git history; the only `DEBUG_SIGNING_KEY=` hits are test constants.

## Reproduction
Not run. Read the Makefile and ignore files, and ran `git check-ignore -v caddy caddygee-server Caddyfile` plus a history grep for private-key and token patterns. Nothing was found.

## Impact
Credential theft limited to a developer machine running untrusted bundles or fragments locally.

## Recommendation
- Mount only ADC: `--volume $(HOME)/.config/gcloud/application_default_credentials.json:/tmp/adc.json:ro --env GOOGLE_APPLICATION_CREDENTIALS=/tmp/adc.json`. Better still, use impersonated short-lived credentials.
- Switch `Dockerfile.test.dockerignore` to an allowlist: `*`, then `!cmd/ !internal/ !modules/ !integration/ !testdata/ !go.mod !go.sum`. Add `*.pem`, `*.key` and `*.p12` to `.gitignore`.
