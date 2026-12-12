# AUTH-09: `verify_jwt`, `verify_google_idtoken` and `google_auth` silently ignore unknown subdirectives

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | Caddyfile parsers for the auth modules (top level and inside `when`) |
| Location | `modules/apigeecompat/verify_jwt.go:296-336`; `modules/apigeecompat/verify_google_idtoken.go:134-160`; `modules/apigeecompat/google_auth.go:104-121`; `modules/apigeecompat/conditional.go:431-475`, `:639-665` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | None directly; a typo in a hand-written fragment silently drops a check |
| CWE | CWE-1286 Improper Validation of Syntactic Correctness of Input |
| Status | Open |

## Summary
The `switch` statements in these parsers have no `default` case, so a misspelled `audience`, `issuer` or `allowed_emails` is dropped and the route deploys without that check. `verify_api_key` does reject unknown subdirectives, so the behaviour isn't consistent.

## Reproduction
`caddy adapt --validate` (working-tree build) on:

```caddyfile
verify_jwt {
	policy_name P
	jwks_uri https://idp.example.com/jwks
	audiance orders-api
	isuer https://idp.example.com
}
verify_google_idtoken {
	policy_name G
	audience https://gw.example.com
	allowed_email ops@example.com
}
```

The command exited 0. The JSON has no `audience` or `issuer` for `verify_jwt` and no `allowed_emails` for `verify_google_idtoken`. Combined with AUTH-05, the second block accepts any Google account.

## Impact
A typo produces a weaker policy with no error, at both Gate 1 and Gate 2.

## Recommendation
- Add `default: return nil, h.Errf("unrecognised subdirective %q", h.Val())` to every auth parser, including the `when` inner parsers.
- Regression test: adapting each directive with an unknown subdirective fails.
