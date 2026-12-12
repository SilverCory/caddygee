# TRN-03: A flow condition that fails to translate, fully or partly, becomes a broader matcher and captures other flows' traffic

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | condition translation (`internal/condition`), flow mapping, Caddyfile emitter |
| Location | `internal/condition/matcher.go:281-327`, `:357-365`, `:407-413`; `internal/condition/condition.go:66-68`; `internal/transpiler/mapper.go:326-336`, `:221-223`; `internal/transpiler/emitter_caddyfile.go:144-149`, `:213-217` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (flow conditions translate exactly, using CEL expressions for OR, NOT and query parameters, or fail the transpile) |

## Summary
Apigee runs only the first Flow whose condition is true, so a broader flow placed earlier steals requests from a later one. The translator drops any sub-expression it can't express, and keeps whatever is left as the matcher. If nothing is left, the flow is emitted as a bare `route {}` that matches every request under the base path. The `# WARNING` comments are also suppressed in that case. A "public" flow with a JavaRegex, `&&`, query-parameter or NOT condition therefore swallows the authenticated flows after it.

## Details
| Input | What happens | Result |
|---|---|---|
| `proxy.pathsuffix JavaRegex "..."` (also `~`, `~~`, `~/`) | `matcher.go:357-359` adds Unsupported, no path | match-all |
| `a && b`, `a \|\| b` | `condition.Parse` fails (`condition.go:66-68`); `mapper.go:328-332` keeps a matcher with only Unsupported | match-all |
| `request.queryparam.x = "y"`, `request.content`, `client.ip`, flow variables | `matcher.go:412` Unsupported | constraint dropped |
| `NOT (<anything except path/verb-regex/header>)` | `matcher.go:321-322` Unsupported | constraint dropped (inverts to match-all) |
| `A or B` unless both sides are path comparisons | `matcher.go:294-296` keeps only `A` | B's requests fall through to the next flow |
| `request.path ...` | treated as `proxy.pathsuffix`, then the base path is prepended again (`mapper.go:221-223`) | `/orders/orders/...`, never matches, falls through |
| `environment.name = "x"` | dropped (`matcher.go:409-411`) | flow matches in every environment |
| Flow `name` with no ASCII letters under base `/` | `sanitizeName` returns `""`; `emitRouteBlocks` writes `route {` | match-all |

`emitMatcher` returns early when `!hasConstraints` (`emitter_caddyfile.go:147-149`), so the WARNING lines are never written for the match-all case.

## Reproduction
Scratch harness `scratchpad/review-TRN/mkb.sh` and `run.sh`. Each bundle has base `/orders`. A RaiseFault 401 named `Deny` stands in for an auth policy. Bundles were transpiled with `--fragment` and run in the custom Caddy, with a backend that echoes the path.

| Bundle | Flows (in order) | Request | Expected (Apigee) | Observed |
|---|---|---|---|---|
| c1 | `public`: `proxy.pathsuffix JavaRegex "^/public/.*"`; `private`: `MatchesPath "/**"` + Deny | `GET /orders/admin/users` | 401 | `backend saw GET /admin/users [200]` |
| c2 | `public`: `request.verb = "GET" && proxy.pathsuffix MatchesPath "/public/**"`; `private`: `/**` + Deny | `POST /orders/private/x` | 401 | 200 |
| c3 | `write`: `(request.verb = "POST") or (request.verb = "DELETE")` + Deny; `read`: `/**` | `DELETE /orders/x` | 401 | 200 (POST → 401) |
| c4 | `readonly`: `NOT (request.verb = "POST")`; `write`: `request.verb = "POST"` + Deny | `POST /orders/x` | 401 | 200 |

c1 emitted the public flow as `route { uri strip_prefix /orders; reverse_proxy ... }` with no matcher and no warning.

## Impact
Any proxy whose earlier flow uses a condition outside the small supported subset loses the policies in its later flows. JavaRegex and query-parameter conditions are common in real bundles. This bypasses authentication or authorization for the paths those later flows protected.

## Recommendation
- Treat any untranslatable sub-expression as a hard transpile error, or fall back to a runtime check: emit the route with an `expression`/custom matcher that evaluates the full condition. Never emit a narrower set of constraints than the source.
- For a dropped constraint inside OR, or under NOT, the safe direction depends on the flow, so refusing is the only correct default.
- Map `request.path` to the full path (no base prefix) and `proxy.pathsuffix` to the suffix.
- Fail if `sanitizeName` returns an empty name.
- Tests: each row of the table above must either fail to transpile or produce a matcher that rejects the "Observed" request.
