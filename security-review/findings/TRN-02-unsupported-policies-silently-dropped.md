# TRN-02: Unsupported or unresolvable policies are emitted as comments, so auth policies silently become no-ops

| Field | Detail |
|---|---|
| Severity | High |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli transpile (mapper and Caddyfile emitter) |
| Location | `internal/transpiler/mapper.go:400-409`, `:432-455`, `:535-540`; `internal/transpiler/emitter_caddyfile.go:233-236`, `:544-547`; `internal/apigee/parser.go:176-179` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | unauthenticated internet client (precondition: a bundle uses any policy type the gateway lacks) |
| CWE | CWE-636 Not Failing Securely ('Failing Open') |
| Status | Fixed on release (unsupported policies, missing Step policies and duplicates fail the transpile; --skip-policy drops named non-security policies only) |

## Summary
A Step whose policy type has no module, or whose name doesn't resolve to a policy, is mapped to `http.handlers.unknown`. The Caddyfile emitter writes that as a `# WARNING` comment and nothing else. Transpile exits 0 and prints nothing to stderr, and the fragment passes every deploy gate. Common Apigee security policies (OAuthV2, BasicAuthentication, AccessControl, JSON/XML/RegularExpressionProtection, VerifyAPIKey variants we don't parse, HMAC, SAML, GenerateJWT/DecodeJWT) are dropped without anyone noticing, and the proxy serves traffic with no authentication.

## Details
- `parser.go:176-179`: any element not in the switch is stored with only `Type`.
- `mapper.go:535-540`: `default:` returns `PolicyHandler{Module: "http.handlers.unknown"}`. The same happens for a Step name with no matching policy (`:401-409`, for example a typo) and for a Javascript policy whose resource can't be read (`:437-441`).
- `emitter_caddyfile.go:234-236`: `if shortName == "unknown" { fmt.Fprintf(b, "# WARNING: unsupported policy ...") ; return }`. Inside `when`, the step is skipped the same way (`:544-547`).
- Only the JSON emitter fails closed: it emits `"handler":"unknown"`, which Caddy refuses to load. The deploy path uses Caddyfile.

## Reproduction
Bundle `scratchpad/review-TRN/unsup/` (base `/orders`) with PreFlow steps `OAuth-Verify` (OAuthV2 VerifyAccessToken), `Basic-Auth`, `IP-Allowlist` (AccessControl, `noRuleMatchAction="DENY"`), `JSON-Threat` (conditional), and `Typo-Policy-Name` (no such policy), plus one GET flow.
```text
$ caddygee-cli transpile --input unsup/apiproxy --fragment -o unsup.caddyfile ; echo rc=$?
rc=0
	route @orders__endpoint_default {
		flow_state
		# WARNING: unsupported policy "OAuth-Verify" — no Caddy module available
		# WARNING: unsupported policy "Basic-Auth" — no Caddy module available
		# WARNING: unsupported policy "IP-Allowlist" — no Caddy module available
		# WARNING: unsupported policy "JSON-Threat" skipped (no Caddy module available)
		# WARNING: unsupported policy "Typo-Policy-Name" — no Caddy module available
		route @orders_get {
			uri strip_prefix /orders
			reverse_proxy http://orders-backend.internal:8080
```
`caddy adapt --validate` on the wrapped fragment returns 0. A GET to `/orders/...` reaches the backend with no credentials.

## Impact
Every unsupported auth or threat-protection policy fails open. The migration from Apigee is exactly where this happens: a bundle that relied on OAuthV2 or an IP allowlist is published to the internet unauthenticated, and the only trace is a comment in a generated file.

## Recommendation
- Make an unresolvable Step a hard error in `Transpile`: an unknown policy name, an unknown type, or a resource that can't be read. Allow an explicit opt-out per policy type (for example `--allow-unsupported=StatisticsCollector,MessageLogging`) for types with no security effect, and default to denying the rest.
- Print every remaining warning to stderr and exit non-zero unless `--allow-unsupported` covers it.
- Test: a bundle with an OAuthV2 step makes `transpile` fail, and a Step naming a missing policy makes it fail.
