# POL-24: Unicode case folding routes a path to a proxy whose base path flow_state then can't remove

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | flow_state (`newRequestPaths`), reject_ambiguous_path |
| Location | `modules/apigeecompat/context.go:244-256`; Caddy `modules/caddyhttp/matchers.go:442` |
| Affects | release |
| Attacker | unauthenticated internet client |
| CWE | CWE-178 Improper Handling of Case Sensitivity |
| Status | Open |

## Summary
This is a residual of POL-01. Caddy's path matcher lower-cases the request path with `strings.ToLower`, which maps `K` (U+212A KELVIN SIGN) to `k` and `İ` (U+0130) to `i`. A request for `/%E2%84%AAiosk/admin/users` therefore reaches the `/kiosk` tenant handle and proxy route. `newRequestPaths` compares the base path byte-for-byte length with `EqualFold`, the lengths differ, and it falls back to `proxy.pathsuffix` = the whole path. Step conditions on `proxy.pathsuffix` are skipped, and `strip_prefix` doesn't strip either.

## Details
- `context.go:251-253`: `strings.EqualFold(p[:len(basePath)], basePath)` slices by the base path's byte length; a 3-byte `K` shifts the slice. On a mismatch the suffix silently becomes the full path instead of the request being refused.
- Any base path containing `i` or `k` is affected (`/api/...`, `/kiosk`, `/bookings`).
- Flow matchers use `(?i:/base)`; Go's regexp folds `K` with `k`, so flows can still match while step guards see the wrong suffix.

## Reproduction
Route `/kiosk*` with `flow_state { base_path /kiosk }`, step `when "proxy.pathsuffix MatchesPath \"/admin/**\"" { raise_fault 403 }`, `uri strip_prefix /kiosk`:
```text
GET /kiosk/admin/users            -> 403 {"blocked":true}
GET /%E2%84%AAiosk/admin/users    -> upstream saw /Kiosk/admin/users  (guard skipped)
GET /k%C4%B0osk/admin/users       -> upstream saw /kİosk/admin/users  (guard skipped)
```
`TestSecurity_POL24_UnicodeFoldedBasePathKeepsSuffix` (`modules/apigeecompat/security_pol2_test.go`) reports `proxy.pathsuffix` as the whole path.

## Impact
Step guards based on `proxy.pathsuffix` (RaiseFault, conditional auth, quota) don't run for these requests. The upstream receives the unstripped path with the Unicode character, so exploiting it needs a backend that folds Unicode case or ignores the prefix; most return 404.

## Recommendation
Fail closed in `flow_state`: when the cleaned path doesn't start with the base path under ASCII-only case folding, answer 404 instead of using the whole path as the suffix. Also consider rejecting, in `reject_ambiguous_path`, paths whose `strings.ToLower` contains ASCII letters the original didn't (non-ASCII characters that lower to ASCII). Keep the test above.
