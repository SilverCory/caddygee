# CLI-19: Sync creates apps and secrets under a product it refused, taking those names from the product's owner

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers sync |
| Location | `internal/apikeys/sync.go:154-162`, `internal/apikeys/sync.go:233-244`, `internal/apikeys/sync.go:64-69` |
| Affects | release |
| Attacker | Tenant or pipeline that runs `consumers sync` with a folder named after another project's proxy |
| CWE | CWE-400 Uncontrolled Resource Consumption (name squatting) |
| Status | Open |

## Summary
Product, app and secret IDs are global: `<api>`, `<api>_<consumer>` and `apikey_<api>_<consumer>`. When `syncProduct` refuses another project's product, `run` still calls `syncApp` for each consumer. That creates an app owned by the caller under the other project's product ID, mints a key and creates the secret. The key never works, because the app's project doesn't match the routes. But the name is taken, and the product's real owner then can't add that consumer: `app payments_partner belongs to project "proj-other"; rename the consumer`.

## Details
- `run` reports the product error and carries on to the consumers (`sync.go:156-161`).
- `syncApp` doesn't check that the product belongs to the owner. It checks only the app and the secret.
- Products are first come, first served on the folder name too, so one project can claim `orders` before the project that deploys `/orders` does.

## Reproduction
`TestSecurity_CLI19_NoAppsUnderARefusedProduct` (`internal/apikeys/security_cli2_test.go`): `proj-payments` owns `payments`. A `proj-other` sync of `payments/partner` prints:
```text
ERROR: product payments belongs to project proj-payments; rename the proxy folder
app payments_partner: create, mint key into secret apikey_payments_partner
```
The owner's later sync of consumer `partner` then fails.

## Impact
Denial of service against another project's consumer and product names, plus stray keys and secrets. No access is granted.

## Recommendation
Skip an API's consumers when its product sync fails. Longer term, namespace IDs by owner (for example `<owner>__<api>`), as round 1 suggested for CLI-02, so names can't collide across projects. Regression test: the test above.
