# AUTH-02: PR #10 base_path is not set on flow-level VerifyAPIKey once merged with the PreFlow fix, so K-2 comes back

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | Transpiler `setVerifyAPIKeyBasePath` with `verify_api_key` at request time |
| Location | `internal/transpiler/mapper.go:1006-1033` (#10, recurses only into `ConditionalHandler`); `internal/transpiler/mapper.go:211-247` (working tree, flows wrapped in a `SubrouteHandler` after `strip_prefix`); `modules/apigeecompat/verify_api_key.go:409-413` (#10, `productPath` falls back to `r.URL.Path`) |
| Affects | #10 merged with fix/preflow-scope (whichever lands second); #10 alone for hand-written routes |
| Attacker | Unauthenticated internet client holding any valid key for another proxy |
| CWE | CWE-863 Incorrect Authorization |
| Status | Fixed on release (base_path set inside nested flow routes; verify_api_key without base_path fails closed) |

## Summary
PR #10 fixes K-2 by stamping the proxy's base path into each `verify_api_key`. Its tree walk only descends into `ConditionalHandler`. The PreFlow fix nests every Flow and PostFlow under a `SubrouteHandler` placed after `uri strip_prefix`. After both land, a `VerifyAPIKey` step in a Flow or PostFlow gets no `base_path`, falls back to the rewritten `r.URL.Path`, and K-2 is back. A key for `/payments` is accepted by `/orders` at `/orders/payments/...`.

## Details
- #10 `mapper.go:1013-1027`: `set()` handles `ConditionalHandler` and `PolicyHandler` and returns anything else unchanged. `SubrouteHandler` isn't handled.
- Working tree `mapper.go:225`: `route.Handlers = append([]Handler{RewriteHandler{StripPathPrefix: base}}, route.Handlers...)`. Then `mapper.go:247` nests the flows: `endpoint.Handlers = append(endpoint.Handlers, SubrouteHandler{Routes: flows})`.
- #10 `verify_api_key.go:409`: with `BasePath` empty, `productPath` returns `r.URL.Path`. That's the stripped suffix, the same input K-2 abused.

The merge conflicts are only mechanical: the `return routes, nil` call site no longer exists, and `verifyAPIKeyConfig` gained `PolicyName`. Resolving them the obvious way leaves this bug in place, and both branches' unit tests still pass.

## Reproduction
1. Copied the working tree to scratch and applied `git diff master...fix/verify-api-key-base-path`. Resolved the rejected hunks by hand: called `setVerifyAPIKeyBasePath([]*Route{endpoint}, …)` before the final return, and added the `BasePath` field, emitter line and conditional parser case. `go test ./internal/transpiler ./modules/apigeecompat` passes.
2. `caddygee-cli transpile --input testdata/integration/verify_api_key/apiproxy --fragment` (VerifyAPIKey in a Flow, base path `/test/verify-api-key`) emits:
   ```caddyfile
   route @test_verify_api_key_test {
       uri strip_prefix /test/verify-api-key
       verify_api_key {
           api_key_ref request.header.x-api-key
           policy_name CheckKey
       }
   ```
   No `base_path` line.
3. Against the Firestore emulator (product `payments` with `base_paths ["/payments"]` and key `payments-key`):
   ```text
   payments-key /test/verify-api-key/x          => No matching API product for request path [401]
   payments-key /test/verify-api-key/payments/x => upstream saw /payments/x [200]
   ```

## Impact
Any proxy that runs `VerifyAPIKey` inside a conditional Flow or PostFlow accepts keys for any other product, as long as the client puts that product's base path after the proxy's base path. This is the K-2 bypass again. Flow-level key checks are common in Apigee bundles.

The fallback has the same effect on hand-written fragments on #10 alone: a route with `uri strip_prefix` before `verify_api_key` and no `base_path` is still K-2 vulnerable.

## Recommendation
- Make `setVerifyAPIKeyBasePath` recurse into `SubrouteHandler.Routes`. Better, stamp `base_path` in `mapPolicyToHandler` or `mapProxyEndpointRoutes` while handlers are built, so no wrapper type can be missed.
- In `verify_api_key`, fail closed (500 at provision, or 401) when `base_path` is empty, instead of falling back to `r.URL.Path`. Require hand-written routes to set it.
- Regression test: transpile a bundle with VerifyAPIKey in a Flow and in a PostFlow, and assert every emitted `verify_api_key` block carries `base_path`. Also add an integration test: a `/payments` key on `/orders/payments/x` gets 401.
