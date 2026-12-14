# Service Mesh — Service-to-Service Auth

## Context

caddygee already handles outbound auth to Cloud Run backends via `google_auth`: the gateway's `reverse_proxy` transport adds a Google OIDC ID token when it sends to the audience's host over verified HTTPS (see [`google_auth`](policies.md#google_auth)). The missing pieces for a full mesh are:

1. **Inbound**: no module to verify incoming Google OIDC tokens from other Cloud Run services — `verify_jwt` handles generic JWTs but has no Google-specific wiring.
2. **Callout auth**: `service_callout` makes HTTP sub-requests but cannot attach an OIDC token, so service-to-service callouts are unauthenticated.

The goal: two caddygee deployments (or any Cloud Run services) can mutually authenticate using GCP service account identity, with no API keys or static secrets — just ADC on the caller side and OIDC verification on the receiver side.

**Why not mTLS?** Cloud Run doesn't support mTLS at the infrastructure level; OIDC is the idiomatic Cloud Run service-to-service auth mechanism.

> **Implementation note:** `assign_message` as an inner `when` handler is already implemented (`conditional.go`). The `/deploy` route is now wired through Caddy's global block — mesh fragments must not use catch-all routes that intercept `/deploy`. The integration test harness (`integration/harness_test.go`) supports `CADDYGEE_BYPASS_AUTH=1` for testing without live GCP credentials.

---

## New Modules

### 1. `verify_google_idtoken` — inbound OIDC verification

New file: `modules/apigeecompat/verify_google_idtoken.go`

```go
type VerifyGoogleIDToken struct {
    // PolicyName namespaces the flow variables set on success.
    PolicyName string `json:"policy_name"`
    // Audience is this service's own Cloud Run URL — the expected `aud` claim.
    Audience string `json:"audience"`
    // AllowedEmails is the required allowlist of caller emails, exact or *@<domain>.
    AllowedEmails []string `json:"allowed_emails,omitempty"`
    // ForwardToken keeps the verified token in Authorization for the upstream.
    ForwardToken bool `json:"forward_token,omitempty"`

    logger *zap.Logger
}
```

**Caddyfile syntax:**
```caddyfile
verify_google_idtoken {
    policy_name   MeshAuth
    audience      https://service-b-abc123-nw.a.run.app
    allowed_emails service-a@my-project.iam.gserviceaccount.com
}
```

**How it works:**
- Extracts the Bearer token from the `Authorization` header (`singleBearer()` in `verify_jwt.go`); more than one header or token gets 401
- Calls `idtoken.Validate(ctx, token, audience)` — handles JWKS fetch, caching, signature, expiry, issuer, and audience in one call. No manual JWKS code needed.
- Checks `payload.Claims["email"]` against `AllowedEmails`, case-insensitively; rejects with 403 if not found. An empty allowlist fails `Provision`
- Removes the `Authorization` header before calling the next handler, unless `forward_token` is set, so upstreams can't replay a token whose audience is the gateway
- On success, stores into FlowState: `google_idtoken.<policy>.email`, `google_idtoken.<policy>.sub`, `google_idtoken.<policy>.hd`
- On failure: 401 with `{"error":"unauthorized"}`

**Inject-able validate function for tests** (package-level var):
```go
var googleIDTokenValidate = idtoken.Validate
```

**Module registration** (pointer receiver):
```go
func init() {
    caddy.RegisterModule(new(VerifyGoogleIDToken))
    httpcaddyfile.RegisterHandlerDirective("verify_google_idtoken", parseVerifyGoogleIDTokenCaddyfile)
}
func (*VerifyGoogleIDToken) CaddyModule() caddy.ModuleInfo { ... }
```

---

### 2. `service_callout` — add `audience` for outbound OIDC

Modify: `modules/apigeecompat/service_callout.go`

Add one field and its token source:
```go
type ServiceCallout struct {
    // ... existing fields unchanged ...

    // Audience, if set, fetches a Google OIDC ID Token for this audience
    // and attaches it as Authorization: Bearer on the outbound request.
    // Mirrors google_auth behaviour for sub-requests.
    Audience string `json:"audience,omitempty"`

    tokenSource oauth2.TokenSource // non-nil when Audience is set
}
```

**In `Provision`:** when `Audience != ""`, call `idtoken.NewTokenSource(context.Background(), s.Audience)` and store as `s.tokenSource`.

**Sending:** the callout client's transport is wrapped in `idtokenbind.Transport`, which adds the `Authorization` header to each request it sends, only to the audience's host over verified HTTPS. The flow state and the request `ServeHTTP` builds never hold the token, and a redirect to another host fails the callout.

**In `parseServiceCalloutCaddyfile`:** add `case "audience":` subdirective.

---

## Transpiler Changes

### `internal/transpiler/mapper.go`

Add new handler type and config struct:

```go
type VerifyGoogleIDTokenHandler struct {
    Type   string          `json:"type"`
    Config json.RawMessage `json:"config,omitempty"`
}

type verifyGoogleIDTokenConfig struct {
    PolicyName    string   `json:"policy_name"`
    Audience      string   `json:"audience"`
    AllowedEmails []string `json:"allowed_emails,omitempty"`
}
```

Extend `serviceCalloutConfig` with `Audience string \`json:"audience,omitempty"\``.

The `VerifyGoogleIDToken` bundle policy (a caddygee extension, see [policies.md](policies.md)) maps to `verify_google_idtoken`, so bundles can express it without hand-editing fragments.

### `internal/transpiler/emitter_caddyfile.go`

Add emit case in `emitHandler` for `"verify_google_idtoken"` (after the `verify_jwt`/`verify_api_key` cases):

```go
if shortName == "verify_google_idtoken" && len(v.Config) > 0 {
    var cfg verifyGoogleIDTokenConfig
    if err := json.Unmarshal(v.Config, &cfg); err == nil {
        fmt.Fprintf(b, "%sverify_google_idtoken {\n", indent)
        fmt.Fprintf(b, "%s\tpolicy_name %s\n", indent, cfg.PolicyName)
        fmt.Fprintf(b, "%s\taudience %s\n", indent, cfg.Audience)
        for _, email := range cfg.AllowedEmails {
            fmt.Fprintf(b, "%s\tallowed_emails %s\n", indent, email)
        }
        fmt.Fprintf(b, "%s}\n", indent)
        return
    }
}
```

Extend the `service_callout` emit case to include `audience` when set.

### `modules/apigeecompat/conditional.go`

Add `"verify_google_idtoken"` to the inner handler switch in the `when` block parser. Follow the same pattern as `verify_api_key`.

---

## Caddyfile Examples

**Service B receiving mesh calls:**
```caddyfile
route /internal/* {
    flow_state
    verify_google_idtoken {
        policy_name   MeshAuth
        audience      https://service-b-abc123-nw.a.run.app
        allowed_emails service-a@project.iam.gserviceaccount.com
    }
    reverse_proxy localhost:8081
}
```

**Service A making an authenticated sub-request:**
```caddyfile
route /api/* {
    flow_state
    service_callout {
        target_url   https://service-b-abc123-nw.a.run.app/internal/enrich
        audience     https://service-b-abc123-nw.a.run.app
        response_var enrichResult
    }
    reverse_proxy https://upstream
}
```

**Existing `google_auth` pattern for `reverse_proxy` targets.** The upstream must be the audience's host over `https`. Handlers and later routes never see the token, and a request carrying it to any other host, over plain HTTP or with `tls_insecure_skip_verify` is refused:
```caddyfile
route /api/* {
    flow_state
    google_auth https://service-b-abc123-nw.a.run.app
    reverse_proxy https://service-b-abc123-nw.a.run.app
}
```

---

## Implementation Order

1. `modules/apigeecompat/verify_google_idtoken.go` — new file, self-contained
2. `modules/apigeecompat/verify_google_idtoken_test.go` — unit tests with injected validate func
3. `modules/apigeecompat/service_callout.go` — add `Audience` + token source
4. `modules/apigeecompat/service_callout_test.go` — add audience test with injected token source
5. `modules/apigeecompat/conditional.go` — add `verify_google_idtoken` to inner handler switch (`assign_message` already done)
6. `internal/transpiler/mapper.go` — add `verifyGoogleIDTokenConfig`, extend `serviceCalloutConfig`; `Options.AdminAddress` already exists — do not re-add
7. `internal/transpiler/emitter_caddyfile.go` — emit both types; pass `opts.AdminAddress` to `cloudRunGlobalBlock(adminAddr, trustedProxies)` (signature changed in c690a5a)

Steps 1–4 can be tested independently of 5–7. New integration tests go in `integration/mesh_test.go` using the existing harness.

---

## What NOT to Build

- **`mesh` Caddy app module** — no central service registry needed; Cloud Run URLs are the registry.
- **Manual JWKS for `verify_google_idtoken`** — `idtoken.Validate` handles it with internal caching.
- **Auto-transpile Apigee `VerifyJWT` → `verify_google_idtoken`** — leave for a follow-up.
- **Token revocation checking** — Google OIDC tokens are 1-hour max; not appropriate on the fast path.
- **Workload Identity Federation** — ADC on Cloud Run covers the use case.
- **Distributed `spike_arrest`** — out of scope.

---

## Verification

```bash
# Build and vet
go build ./... && go vet ./...

# Unit tests (no live GCP)
go test -race ./modules/apigeecompat/... ./internal/transpiler/...

# Full integration suite via Docker (no live GCP)
make test-integration

# Mesh integration tests once written
go test -tags integration -run TestMesh ./integration/

# Live token test (requires Cloud Run SA with ADC)
go test -tags integration -run TestVerifyGoogleIDToken_LiveToken ./modules/apigeecompat/
```

The integration harness (`integration/harness_test.go`) launches real `caddy` and `caddygee-server` subprocesses with `CADDYGEE_BYPASS_AUTH=1` and in-process fakeGCS — no live GCP required for functional mesh routing tests.
