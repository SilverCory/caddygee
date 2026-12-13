# POL-23: `reject_ambiguous_path` passes `..;` path parameters, double-encoded `%25xx` and overlong UTF-8

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) at the gateway; Likely for the backend behaviour, which wasn't run |
| Component | reject_ambiguous_path |
| Location | `modules/apigeecompat/path_guard.go:47-67` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-22 Improper Limitation of a Pathname to a Restricted Directory |
| Status | Open |

## Summary
This is an incomplete fix of SYS-06. The guard rejects `%2f`, `%5c`, `%2e`, control characters and `.`, `..` or empty segments, so the gateway and the upstream see the same path. Three common ways a backend reads a path differently still pass: `;` path parameters (`/..;/`, which Tomcat, Jetty and Spring treat as `..`), double encoding (`%252e%252e`, `%252f`, which a backend that decodes twice turns into `..` and `/`), and overlong UTF-8 (`%c0%ae`). Path-scoped flows and step guards are evaluated on the gateway's reading, and the upstream acts on its own.

## Details
- `path_guard.go:48-53` checks the raw path only for the three encodings `%2f`, `%5c`, `%2e`. `%25` is not checked, so `%252e` decodes once to the literal `%2e` and passes.
- `path_guard.go:63`: `path.Clean` treats `..;` as an ordinary segment name.
- `reverse_proxy` forwards the original escaping (`RawPath`), so the upstream receives `/..;/admin` or `/%252e%252e/admin` as sent.
- `extract_vars` and `service_callout` see the once-decoded value: a client value of `%252f..%252f` becomes `%2f..%2f` in a callout URL (POL-12), which the callout backend decodes into a traversal.

## Reproduction
Caddy from `./cmd/caddy`, route `/kiosk*` with `flow_state`, a step `when "proxy.pathsuffix MatchesPath \"/admin/**\"" { raise_fault 403 }`, `uri strip_prefix` and an echo upstream:
```text
GET /kiosk/admin/users          -> 403 (guard ran)
GET /kiosk/..;/kiosk/admin/users -> upstream saw /..;/kiosk/admin/users
GET /svc/%252e%252e/admin        -> upstream saw raw /%252e%252e/admin
GET /svc/%c0%ae%c0%ae/admin      -> upstream saw raw /%c0%ae%c0%ae/admin
```
A Tomcat-based upstream resolves `/x/..;/admin/users` to `/admin/users`, which the guard on `/admin/**` never saw. `TestSecurity_POL23_PathGuardRejectsParametersAndDoubleEncoding` (`modules/apigeecompat/security_pol2_test.go`) fails for all five probe paths.

## Impact
On Java servlet backends (Tomcat, Jetty, Spring Boot), or any backend that decodes twice, a client reaches upstream paths that no gateway flow or step guard covered: for example a public flow `/public/**` reaching `/admin` via `/public/..;/admin`, or escaping the target's base path. The gateway's own matching stays correct; the bypass is of path-scoped policies.

## Recommendation
Extend `ambiguousPath`: reject a raw path containing `%25`, any `;` in the path, and any percent-encoded byte of 0x80 or above that doesn't form valid UTF-8 (or simply any percent-decoded path that isn't valid UTF-8). Keep the test above, including its controls that ordinary encoded spaces and valid UTF-8 still pass.
