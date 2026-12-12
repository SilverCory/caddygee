# TRN-05: Negated path and method conditions are mistranslated: exclusions miss the base path, and positive and negated methods merge

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | condition translation, flow mapping, JSON emitter |
| Location | `internal/transpiler/mapper.go:221-223`; `internal/condition/matcher.go:302-305`, `:338-341`, `:532-538`; `internal/transpiler/emitter_json.go:64-83` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (negated paths carry the base path; positive and negated methods kept apart; JSON not-list appended) |

## Summary
Three bugs turn negated conditions into matchers broader than Apigee's:
1. `NOT (proxy.pathsuffix MatchesPath ...)` becomes `not path <suffix>`, but only `Paths` get the base path prepended, not `ExcludePaths`. The exclusion never matches, so the flow matches the excluded paths too.
2. `Methods` serves both positive (`request.verb = "POST"`) and negated (`NOT (request.verb ~~ "^(...)$")`) methods, with one `NegateMethods` flag. Combining them inverts the positive part.
3. In the JSON emitter, `m["not"]` for negated methods is overwritten by the `ExcludePaths` and `NegateHeaderRegexp` arrays, so negated methods are dropped.

## Details
- `mapper.go:221-223` rewrites `route.Matcher.Paths[j] = base + p` and leaves `ExcludePaths` alone.
- `matcher.go:340` appends positive methods and `appendNotMethods` (`:532-538`) sets `NegateMethods = true` on the same slice. `request.verb = "POST" and NOT (request.verb ~~ "^(OPTIONS)$")` emits `not method POST OPTIONS`.
- `emitter_json.go:66` sets `m["not"] = map{...method...}`, then `:82` replaces it with `[]map{path...}`.

## Reproduction
c5 (base `/orders`): flow `public` on `NOT (proxy.pathsuffix MatchesPath "/admin/**")` with no policies, then flow `admin` on `MatchesPath "/admin/**"` with Deny (RaiseFault 401).
```text
emitted:  @orders_public { not path /admin/** }
GET /orders/admin/x -> backend saw GET /admin/x [200]   (Apigee: 401 via admin flow)
```
c17: the flow `w` condition `request.verb = "POST" and NOT (request.verb ~~ "^(OPTIONS)$")` emits `@orders_w { not method POST OPTIONS }`. The flow meant for POST matches GET, PUT and DELETE, and not POST.
JSON: `NOT (request.verb ~~ "^(POST|DELETE)$") and NOT (proxy.pathsuffix MatchesPath "/admin/**")` with `-f json` gives `{"not":[{"path":["/admin/**"]}]}`. The method negation is gone, and the path again has no base.

## Impact
Under a base path, the common "everything except X" public flow covers X as well. If it comes before the flow that protects X, X is reachable without that flow's policies. The method merge sends a flow's policies to the wrong verbs.

## Recommendation
- Prefix `ExcludePaths` with the base path, the same way `Paths` are prefixed.
- Keep `Methods` and `NotMethods` as separate fields and emit both, or reject the mixed form.
- In the JSON emitter, build `not` as a list and append to it, never assign over it.
- Tests: transpile c5 and c17, and assert that `/orders/admin/x` misses `public` and that `w` matches only POST, in both Caddyfile and JSON output.
