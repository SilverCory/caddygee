# TRN-22: Requests with a lower- or mixed-case method skip `request.verb` flows and steps and reach the upstream

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (reproduced) |
| Component | `request.verb` translation, `when` evaluator, request path guard |
| Location | `internal/condition/matcher.go:180-193`; `modules/apigeecompat/condition_eval.go:583-584`; `modules/apigeecompat/path_guard.go:37-65` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-178 Improper Handling of Case Sensitivity |
| Status | Open |

## Summary
Go's HTTP server accepts any token as a method, including `delete` and `Delete`. Flow conditions on `request.verb` become Caddy `method` matchers, which compare exactly, and `when` compares `r.Method` exactly, so a `delete` request matches neither a `DELETE` flow nor a `DELETE` step. `reverse_proxy` forwards the method unchanged, and many backends (Django, Werkzeug/Flask and others) upper-case it and run their DELETE handler. The translator also upper-cases the literal (`request.verb = "get"` becomes `method GET`) while `when` doesn't, so the same condition differs between flows and steps.

## Details
- `matcher.go:183-187`: the literal is upper-cased; the request method isn't.
- `condition_eval.go:583-584`: `request.verb` is `r.Method` as sent.
- `path_guard.go:37-65`: `reject_ambiguous_path` checks the path only.
- Apigee's handling of non-canonical method case wasn't checked; the gateway's exposure doesn't depend on it.

## Reproduction
`TestSecurity_TRN22_LowercaseMethodCannotSkipMethodFlow`: flow `del` on `request.verb = "DELETE"` with `Deny`, flow `rest` on `/**`:
```text
DELETE /orders/items/1 -> 401
delete /orders/items/1 -> 200 "be saw delete /items/1"
Delete /orders/items/1 -> 200 "be saw Delete /items/1"
```

## Impact
Method-scoped protections (admin-only DELETE or PUT, write quotas, extra JWT checks on mutations) are bypassed against any backend that treats method names case-insensitively.

## Recommendation
Reject requests whose method isn't an upper-case token (or isn't in a configured set) in `reject_ambiguous_path`, before any tenant route; don't upper-case the literal in the translator, so flows and `when` agree. Test: the test above must not reach the upstream.
