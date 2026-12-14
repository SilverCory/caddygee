# SRV-23: Any admin caller can revoke any debug token, and the token ID isn't checked

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-server /debug-token/revoke |
| Location | `cmd/caddygee-server/main.go` (`handleRevokeDebugToken`) |
| Affects | release |
| Attacker | tenant service account in `CADDYGEE_ALLOWED_CALLERS` |
| CWE | CWE-639 Authorization Bypass Through User-Controlled Key |
| Status | Open |

## Summary
`/debug-token/revoke` checks only that the caller may use the admin API, then writes the given ID to `debug_blocklist`. It doesn't check that the caller issued the token, so any tenant's service account can revoke another tenant's or an operator's debug token if it knows the token ID. The ID is also written as a Firestore document ID without validation.

## Details
`handleRevokeDebugToken` calls `verifyAdminCaller`, reads `id` from the form, and sets `debug_blocklist/<id>` with `revoked_by` set to the caller. Debug tokens are `<id>.<b64url(sub)>.<hmac>`, and the ID appears in the gateway's logs (`issued debug token id=…`) and in every request that carries the token, so another tenant's upstream sees it. Nothing records which caller a token was issued to.

Found by the POL reviewer in round 2 and confirmed while adding tests for uncovered code.

## Reproduction
`TestSecurity_SRV23_DebugTokenRevokedOnlyByItsOwner` (`cmd/caddygee-server/admin_status_test.go`): project A gets a debug token from `/debug-token`, and project B posts its ID to `/debug-token/revoke`. The server answers `204` and writes the blocklist entry.

## Impact
A tenant can switch off another tenant's or an operator's debug session, which is a nuisance during an incident. It can't read or forge tokens. Precondition: the token's ID, which the victim's own upstreams and the gateway's logs see.

## Recommendation
Accept the whole token instead of its ID and verify it, then allow the revoke only when the token's subject is the caller's, or the caller is an operator. Validate the ID format before using it as a document ID. Regression test: another project's revoke is refused and writes nothing; the owner's and an operator's revoke still work.
