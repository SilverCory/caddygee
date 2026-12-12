# KNOWN-01: PreFlow policies never run, and would apply to every proxy if they did

| Field | Detail |
|---|---|
| Severity | Critical |
| Confidence | Confirmed (reproduced) |
| Component | Transpiler route layout |
| Location | `internal/transpiler/mapper.go` (`mapProxyEndpointRoutes`), `internal/transpiler/emitter_caddyfile.go`, `internal/transpiler/emitter_json.go` |
| Affects | master (fixed in the fix/preflow-scope working tree) |
| Attacker | Unauthenticated internet client |
| CWE | CWE-696 Incorrect Behavior Order; CWE-863 Incorrect Authorization |
| Status | Open on master; fixed on fix/preflow-scope (uncommitted); advisory GHSA-jwh6-crp5-pg6r |

## Summary
PreFlow steps were emitted as a top-level `route` with no matcher. Caddy's Caddyfile adapter sorts routes with matchers before routes without, so the flow route proxied the request before the PreFlow route was reached. Any key, token, quota or spike-arrest check in PreFlow was skipped.

## Details
Caddyfile output, before the fix:

```caddyfile
@orders_all {
	path /orders /orders/*
}
route {                 # PreFlow, sorted last
	flow_state
	verify_api_key { api_key_ref request.header.x-api-key }
}
route @orders_all {     # Flow, sorted first; reverse_proxy ends the request
	flow_state
	uri strip_prefix /orders
	reverse_proxy ...
}
```

The JSON emitter had the opposite fault. Every route was `terminal`, so the unmatched PreFlow route matched every request and the flows never ran.

Even in the right order, an unmatched PreFlow route would apply to every proxy on the gateway, because fragments are merged into one site.

## Reproduction
`integration/preflow_scope_test.go` (`TestPreFlowVerifyAPIKeyScopedToProxy`) with the Firestore emulator:

| Request | Expected | Master |
|---|---|---|
| no key → `/orders/x` | 401 | 200 |
| payments key → `/orders/x` | 401 | 200 |
| made-up key → `/payments/x` | 401 | 200 |

## Impact
Requests with no credentials reach the upstream on any proxy that authenticates in PreFlow.

## Recommendation
Emit one route per proxy endpoint, matched on its base path, containing the PreFlow steps followed by the flows as nested routes. This is implemented on fix/preflow-scope. Keep `TestPreFlowVerifyAPIKeyScopedToProxy` and the transpiler tests in `internal/transpiler/endpoint_scope_test.go` as regression tests.
