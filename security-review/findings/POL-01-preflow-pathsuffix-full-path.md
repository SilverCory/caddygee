# POL-01: PreFlow `when` conditions see the full path as `proxy.pathsuffix`, so path-guarded PreFlow steps are skipped

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | `when` (conditional.go) + transpiler PreFlow placement |
| Location | `modules/apigeecompat/conditional.go:260-269`, `internal/transpiler/mapper.go:205-207`, `mapper.go:224-225` |
| Affects | fix/preflow-scope (on master PreFlow does not run at all, K-1) |
| Attacker | unauthenticated internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (flow_state takes the base path from the transpiler and fixes cleaned request.path and proxy.pathsuffix (base path removed) at request start) |

## Summary
`resolveVar` maps `proxy.pathsuffix` and `request.path` both to `r.URL.Path`. The K-1 fix places PreFlow steps in the endpoint route before `uri strip_prefix <base>`, which only runs inside each flow subroute. In PreFlow, `proxy.pathsuffix` is therefore `/orders/v1/admin/users` instead of Apigee's `/admin/users`, and any PreFlow step conditioned on `proxy.pathsuffix MatchesPath "/admin/**"` (or `= "/x"`, `StartsWith`) never fires. A guard such as a RaiseFault that blocks admin paths fails open.

## Details
`conditional.go:265`:
```go
case "proxy.pathsuffix", "request.path":
    return r.URL.Path
```
`mapper.go:205-207` appends PreFlow steps directly to the endpoint route; the `RewriteHandler{StripPathPrefix: base}` is only prepended to each flow route (`mapper.go:225`) and the fallback (`mapper.go:236`). The emitted fragment:
```
route @orders_v1__endpoint_default {
    flow_state
    when proxy.pathsuffix MatchesPath "/admin/**" { raise_fault { status_code 403 ... } }
    route {
        uri strip_prefix /orders/v1
        reverse_proxy ...
```
The mismatch also runs the other way: inside flows, after the strip, `request.path` is the suffix, while in Apigee it is the full path including the base path, so `request.path StartsWith "/orders/v1/admin"` never matches in a flow.

Separately, `r.URL.Path` is neither cleaned nor slash-merged, while Caddy's `path` matchers do clean it. `//admin/users` and `/./admin/users` do not match `MatchesPath "/admin/**"` in `when` even when stripping is correct, and the backend usually normalises them back to `/admin/users`.

## Reproduction
Bundle in `scratchpad/review-POL/bundle/b/apiproxy` (PreFlow step `Block-Admin` RaiseFault 403 with condition `proxy.pathsuffix MatchesPath "/admin/**"`, base path `/orders/v1`). Transpiled with `caddygee-cli transpile --fragment`, wrapped in a server block, run with the custom Caddy:
```
$ curl -i http://127.0.0.1:28681/orders/v1/admin/users
HTTP/1.1 200 OK
backend saw /admin/users
```
Expected 403. Unit check via an overlay test: `evalCondition("proxy.pathsuffix MatchesPath \"/admin/**\"")` on `//admin/users` and `/./admin/users` both return false.

## Impact
Any PreFlow security step keyed on the path suffix (block internal paths, require a key on some paths, raise faults for disallowed resources) is silently skipped, and the request reaches the backend. Fail-closed forms (`NOT (proxy.pathsuffix MatchesPath "/public/**")` before VerifyAPIKey) instead over-apply, which breaks public paths and pushes authors to loosen conditions.

## Recommendation
Set `proxy.basepath`, `proxy.pathsuffix` and `request.path` as flow variables in `flow_state` (or a small handler emitted at the top of the endpoint route) from the matched base path and the original request path, and have `resolveVar` read those instead of `r.URL.Path`. Evaluate path conditions on a cleaned path (`path.Clean`, merged slashes), matching what Caddy's matchers see. Add an integration test with a PreFlow RaiseFault on `proxy.pathsuffix MatchesPath "/admin/**"` under a base path, plus `//admin` and `/./admin` variants, expecting 403.
