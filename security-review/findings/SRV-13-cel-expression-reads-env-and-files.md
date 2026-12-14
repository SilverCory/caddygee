# SRV-13: CEL expression matchers read the gateway's environment variables and files

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server fragment policy |
| Location | `cmd/caddygee-server/fragment_policy.go:82-84`, `fragment_policy.go:138-140`, `fragment_policy.go:154-172` |
| Affects | release |
| Attacker | tenant with deploy rights |
| CWE | CWE-200 Exposure of Sensitive Information to an Unauthorized Actor |
| Status | Fixed on release (matchers allowlisted; CEL expressions parsed and limited to transpiler forms with literal, allowlisted request placeholders) |

## Summary
This bypasses the SRV-01 and SRV-04 fixes. The policy blocks `{env.` and `{file.` by searching for those strings and checks only handlers, not matchers. Caddy's `expression` matcher can call `ph(req, "env.NAME")` and `ph(req, "file./path")` directly, and CEL can build the name (`'en' + 'v.X'`). Comparing the value with a request header turns one route into an oracle that reads any environment variable or readable file, a prefix at a time.

## Details
- `checkFragmentSource` and `checkFragmentConfig` look for the literal text `{env.` and `{file.`. A CEL call `ph(req, 'env.X')` contains neither. Caddy's request replacer includes the global `env.` and `file.` providers.
- Matchers in a route's matcher set, and in nested routes, aren't checked at all. Only `path` is read, for claims (`checkTopRouteMatch`). `expression`, `file`, `vars` and other matcher modules pass unchanged. The `file` matcher also reports whether a path exists.

## Reproduction
Real Caddy, with `SRV2_CANARY=s3cr3t-value` in Caddy's environment and a secret file:
```
@env  { path /cel/env;  expression "ph(req, 'en' + 'v.SRV2_CANARY').startsWith(ph(req, 'http.request.header.X-Guess'))" }
@file { path /cel/file; expression "ph(req, 'file.<tmp>/secret.txt').startsWith(ph(req, 'http.request.header.X-Guess'))" }
GET /cel/env  X-Guess: s3c     -> 200 "match"     X-Guess: xyz     -> 404
GET /cel/file X-Guess: FILESEC -> 200 "match"     X-Guess: FILEXYZ -> 404
```
`TestSecurity_SRV13_ExpressionCannotReadEnvOrFiles` covers five forms.

## Impact
A tenant reads `DEBUG_SIGNING_KEY` (and forges debug tokens), any other variable in the container's environment, `/proc/self/environ`, and `/etc/caddy/Caddyfile`. That file is the merged config holding every tenant's fragments, including any credentials they set on upstream requests.

## Recommendation
Allowlist matcher modules as well as handlers: `path`, `method`, `header`, `header_regexp`, `query`, `host`, `not`, and whatever else the transpiler emits. Reject `expression`, `file`, `vars`, `vars_regexp` and any other module. If CEL is ever needed, run it with a replacer that has no `env.`, `file.` or `system.` providers. Keep `TestSecurity_SRV13_*`.
