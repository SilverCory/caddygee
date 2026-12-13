# SRV-19: The admin API's ownership check treats a Firestore read error as "no other owner"

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced with an unreachable Firestore) |
| Component | caddygee-server API key admin API |
| Location | `cmd/caddygee-server/admin_auth.go:106-113` |
| Affects | release |
| Attacker | tenant with admin API access, when Firestore reads fail |
| CWE | CWE-636 Not Failing Securely |
| Status | Open |

## Summary
`existingOwnedByOther` returns false for any error from `Get`, not only `NotFound`. `POST /developers` and `POST /products` then `Set` the document, replacing a record that belongs to another project if the read failed but the write succeeds.

## Details
```go
snap, err := s.fsClient.Collection(collection).Doc(id).Get(ctx)
if err != nil {
	return false
}
```
Timeouts, `Unavailable`, quota errors and permission errors all count as "free to overwrite". IDs come from `slugID`, so a tenant can't choose an ID that makes only the read fail. The caller has to retry until a transient error hits.

## Reproduction
`TestSecurity_SRV19_OwnershipCheckFailsClosed` points a client at a closed port. With `CADDYGEE_SECURITY_RUN_OPEN=1`:
```
existingOwnedByOther reported no conflict when the Firestore read failed; a create then overwrites whatever record is there
```

## Impact
Under Firestore errors, a tenant can overwrite another project's product (its base paths and quota) or developer, and take it into its own project.

## Recommendation
Return "owned by other" (refuse the create with 503) on any error except `codes.NotFound`. Better, create with `Create` (which fails if the document exists) and update only after a successful ownership read in a transaction.
