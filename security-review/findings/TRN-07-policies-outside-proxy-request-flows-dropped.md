# TRN-07: TargetEndpoint flows, PreFlow/PostFlow response steps are dropped, and PostFlow request steps skip requests a flow handled

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | flow mapping (PreFlow scoping fix) |
| Location | `internal/transpiler/mapper.go:207-244`, `:363-369`, `:412-416`; `internal/apigee/types.go:43-49` (TargetEndpoint PreFlow/PostFlow/Flows parsed, never read) |
| Affects | fix/preflow-scope (PostFlow behaviour); master and all branches (dropped steps) |
| Attacker | unauthenticated internet client |
| CWE | CWE-636 Not Failing Securely ('Failing Open') |
| Status | Fixed on release (TargetEndpoint flows and all response steps are mapped in Apigee order, PostFlow runs on flow-matched requests, and inexpressible steps fail the transpile) |

## Summary
Only `ProxyEndpoint.PreFlow.Request`, each Flow's Request/Response and `ProxyEndpoint.PostFlow.Request` are mapped. Everything else in the bundle is ignored without a warning:
- `ProxyEndpoint.PreFlow.Response` and `PostFlow.Response`.
- All of `TargetEndpoint.PreFlow`, `Flows` and `PostFlow`.

After the scoping fix, PostFlow request steps only run in the fallback route, for requests no flow matched. Apigee runs them on every request. Separately, a Step that runs an `AssignTo type="response"` AssignMessage in a request phase is forced to `phase request`.

## Details
- `mapper.go:207-208` maps `ep.PreFlow.Request.Steps` only. `ep.PreFlow.Response` is never read.
- `mapper.go:238-243`: PostFlow request steps are added to `fallback`, which is a sibling of the flow routes in the subroute. A request matched by a flow terminates in that flow's `reverse_proxy` and never reaches them.
- `resolveTargetForEndpoint` (`mapper.go:876-914`) reads only `HTTPTargetConnection`. Nothing reads `TargetEndpoint.PreFlow/Flows/PostFlow`.
- `mapper.go:414-416`: `if phase != "" { cfg.Phase = phase }` overrides the `response` phase that `buildAssignMessageConfig` derived from `AssignTo`.

## Reproduction
Bundle `scratchpad/review-TRN/unsup/` with a TargetEndpoint PreFlow `VerifyAPIKey` (`Key`), and with `Strip-Internal` (AssignMessage removing `X-Internal-Secret` from the response) in both PreFlow/Response and PostFlow/Response. The fragment has no `verify_api_key`, no `Strip-Internal`, and no warning for either. Exit code 0.

c14 has a PostFlow request AssignMessage `Tag`: the emitted `route @orders_admin { ... }` has no `assign_message`. It only appears in the trailing fallback `route { ... }`.

## Impact
Bundles often put backend-facing controls in the TargetEndpoint, such as key checks, header stripping before the backend, and adding backend credentials. Response hygiene (removing internal headers, error masking) goes in the response flows. None of this runs, and nothing tells the operator. Moving these steps to PostFlow doesn't help either, because flow-handled traffic skips them.

## Recommendation
- Map TargetEndpoint PreFlow, Flows and PostFlow (request steps after the ProxyEndpoint flow, response steps wrapping the upstream). If that isn't supported, fail the transpile whenever any of them contains a Step.
- Put PostFlow request steps at the end of every flow route, before the target handlers, not only in the fallback.
- Map PreFlow/PostFlow response steps with `phase response`, or fail.
- Don't override an explicit `AssignTo type="response"`.
- Tests: a bundle with a Step in each of these sections either fails to transpile or yields a fragment where each step runs on a flow-matched request.
