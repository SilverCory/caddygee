# SYS-03: Deploys, config loads and auth failures leave no attributable audit trail

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (read in code; log lines observed in harness runs) |
| Component | caddygee-server `/deploy` and sync, policy modules' rejection paths |
| Location | `cmd/caddygee-server/main.go:229-232`, `:276`, `:328-330`, `:626-628`; `cmd/caddygee-server/sync.go:90`; `modules/apigeecompat/verify_api_key.go`, `verify_jwt.go:97-158`, `verify_google_idtoken.go:86-109` (`debugLog` only) |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | any tenant or bucket writer who wants changes to go unattributed; also hampers incident response for every other finding |
| CWE | CWE-778 Insufficient Logging |
| Status | Open |

## Summary
The gateway can't answer "who changed this route, when, and to what". A successful deploy logs only `deployed <project>/<service> successfully`: not the caller's email, not a hash of the fragment, not what it replaced. Fragments written straight to the bucket bypass the deploy gates and are loaded by every instance's sync with only a count logged. Rejected API keys, JWTs and ID tokens are logged only at debug level, which the default `INFO` log level drops, so credential stuffing against `verify_api_key` is invisible apart from `401`s in the access log.

## Details
| Event | What is logged | Missing |
|---|---|---|
| `/deploy` POST/DELETE success | `deployed %s successfully` / `removed %s successfully` with `<project>/<service>` (`main.go:328-330`) | Caller email (available in `verifyIDToken`, then discarded), fragment SHA-256, previous fragment hash, request ID |
| GCS object written by `/deploy` | Metadata `updated: <timestamp>` only (`main.go:626-628`) | Caller identity, fragment hash |
| `/deploy` auth failure | Reason, e.g. `caller "x" not in CADDYGEE_ALLOWED_CALLERS` (`main.go:229-232`) | Nothing significant; this one is fine |
| Bucket change picked up by sync | `config sync: reloaded %d fragment(s)` (`sync.go:90`) | Which objects changed, their generations, whether they came through `/deploy` |
| Config replaced through the admin API (SUP-01) | Nothing from caddygee-server; Caddy logs a generic load | Detection: sync compares only the bucket fingerprint, so drift is never noticed |
| `verify_api_key` / `verify_jwt` / `verify_google_idtoken` rejection | `debugLog(...)` only, emitted only for requests carrying a valid debug token, and filtered by the default `INFO` level | Policy name, proxy, reason, key hash prefix at `WARN` or `INFO` |

Because #11's `consumers sync` writes Firestore directly, key, app and product changes are attributable only through Firestore data access audit logs, which are off by default in GCP.

## Reproduction
Observed in the harness runs for this review (`review-SYS/itest/*`): every deploy, including the malicious fragments in SRV-01 and SRV-02's reproductions, produced only `deployed evil-project/x successfully`. The unauthorised `/load` through the admin API produced no caddygee-server log line, and the next sync ticks logged nothing because the bucket fingerprint was unchanged. Rejection paths were read in code.

## Impact
After a compromise through SRV-01, SRV-02 or SRV-03 the operator can't tell which service account deployed the malicious fragment, what it contained, or what it overwrote, and can't detect a config replaced through the admin API. Brute-force and key-guessing against `verify_api_key` generates no security signal.

## Recommendation
- Log each deploy as one structured line: caller email, project, service, method, new fragment SHA-256, previous SHA-256, gate results. Store caller email and hash as GCS object metadata too.
- Turn on object versioning on the config bucket so overwritten fragments can be recovered and diffed.
- In sync, log each object name and generation that changed. Periodically compare Caddy's running config (`GET /config/`) against the expected hash and alert on drift.
- Log policy rejections at `INFO` or `WARN` with policy name, base path and reason (never the key itself; see SYS-01).
- Regression test: an integration test asserting that a deploy produces a log line containing the caller identity and fragment hash.
