# CLI-18: Consumers files ignore later YAML documents, read `enabled: null` as enabled, and accept control characters in readers

| Field | Detail |
|---|---|
| Severity | Informational |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli consumers validate/sync, file parsing |
| Location | `internal/apikeys/config.go:117-122`, `internal/apikeys/config.go:32`, `internal/apikeys/config.go:162`, `internal/apikeys/sync.go:363` |
| Affects | release |
| Attacker | Author of a consumers file change (or a templating mistake) that a reviewer approves |
| CWE | CWE-20 Improper Input Validation |
| Status | Open |

## Summary
Three parsing gaps let a consumers file mean something other than what a reviewer sees:
- `parse` reads only the first YAML document, so anything after `---`, such as `enabled: false`, is ignored without an error.
- `enabled: null`, or a bare `enabled:` (for example from an empty template variable), decodes to a nil `*bool` and becomes `Enabled: true`. A revocation written that way does nothing.
- `memberRE` (`\S+`) accepts ESC, NUL, DEL and bidi override characters. Sync prints readers raw (`readers %v`), so a reader can rewrite or hide lines in CI logs, or display as a different address.

## Details
- `dec.Decode(&f)` is called once (`config.go:120`).
- `Enabled: c.Enabled == nil || *c.Enabled` (`config.go:162`).
- `memberRE = ^(user|...):\S+$` (`config.go:32`). RE2's `\S` excludes only ASCII whitespace.

Duplicate keys, unknown fields and string-for-list are already rejected by yaml.v3 with `KnownFields(true)`. Merge keys (`<<: *x`) work inside `consumers` and can copy `enabled: false` or readers between consumers, which is acceptable.

## Reproduction
`TestSecurity_CLI18_AmbiguousConsumersFileRejected` (`internal/apikeys/security_cli2_test.go`): a second document with `enabled: false`, `enabled: null`, a bare `enabled:`, a reader with `\e[2K`, and a reader with U+202E are all accepted, and the first three as enabled.

## Impact
A revocation that silently doesn't happen, and readers that review and logs display misleadingly. GCP rejects malformed member strings, so the control characters can't grant access by themselves.

## Recommendation
- Decode a second time and fail unless it returns `io.EOF`.
- Reject an explicit null `enabled`: decode into a `yaml.Node`, or check `Tag == "!!null"`.
- Restrict readers to printable ASCII (`[\x21-\x7e]+` after the prefix), and print them with `%q`.

Regression test: the test above.
