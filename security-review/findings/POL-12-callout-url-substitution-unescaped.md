# POL-12: `service_callout` inserts flow variables into the URL unescaped, so client data can rewrite the callout path and query

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | service_callout, extract_vars |
| Location | `modules/apigeecompat/service_callout.go:105-110`, `173-182`; `extract_variables.go:85-100`, `147-150` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (where a proxy uses a client value in `target_url`) |
| CWE | CWE-918 Server-Side Request Forgery |
| Status | Open |

## Summary
`resolveFlowVars` pastes values into `target_url` verbatim. `extract_vars` path patterns run on the decoded `r.URL.Path`, and a trailing `{var}` takes the rest of the path, so `%2F`, `%3F` and `%23` arrive as `/`, `?` and `#`. A client can then add `../` segments and a query string to the callout, which carries the gateway's ID token when `audience` is set.

## Details
The only post-substitution check is the scheme prefix (`service_callout.go:108`). A placeholder in the host position (`https://{flowvar.host}/...`) allows full SSRF to any host, including `localhost:2019` (GET only; methods are fixed by config). Unresolved placeholders are left in the URL literally.

## Reproduction
Overlay test `TestPOC_CalloutURLInjection`: `extract_vars` `path_pattern /users/{id}`, `target_url <srv>/v1/users/{flowvar.p.id}/profile`, request `/users/42%2F..%2F..%2Fadmin%2Fdelete%3Fall=1%23`:
```
p.id="42/../../admin/delete?all=1#"  callout request URI="/v1/users/42/../../admin/delete?all=1"
```

## Impact
Path traversal and parameter injection against the callout backend, with the gateway's credentials. Depends on the proxy using client-derived values in the URL, which is common in Apigee bundles.

## Recommendation
Path-escape substituted values (`url.PathEscape`) unless the placeholder is in the query, where `url.QueryEscape` applies; forbid placeholders in the scheme/host part at Provision; after substitution, parse the URL and check the host equals the configured host. Optionally have `extract_vars` match against `r.URL.EscapedPath()`. Test: the request above produces `/v1/users/42%2F..%2F..%2Fadmin%2Fdelete%3Fall=1%23/profile`.
