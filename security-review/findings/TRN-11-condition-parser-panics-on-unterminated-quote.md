# TRN-11: An unterminated quote in a condition panics the transpiler

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | condition parser (`internal/condition`) |
| Location | `internal/condition/condition.go:84-96` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | bundle author |
| CWE | CWE-129 Improper Validation of Array Index |
| Status | Fixed on release (unterminated literals return an error; escapes in literals are unescaped) |

## Summary
`tokenize` scans a quoted string to the closing quote, then slices `s[i:j+1]`. When the quote is never closed, or the string ends in a backslash, `j` is already `len(s)` or `len(s)+1`, so the slice is out of range and `condition.Parse` panics. `caddygee-cli transpile` crashes with a stack trace instead of reporting which condition is bad. Nothing on the gateway calls `condition.Parse`, so the impact is limited to the CLI and CI.

## Details
```go
for j < len(s) && s[j] != quote {
    if s[j] == '\\' {
        j++
    }
    j++
}
tokens = append(tokens, s[i:j+1]) // condition.go:93
```
The quoted token is also kept with its backslashes. `"a\"b"` becomes the literal `a\"b`, not `a"b`.

## Reproduction
`internal/condition/security_trn_test.go`: `TestSecurity_TRN11_MalformedConditionReturnsError` and `FuzzConditionParseNeverPanics`.
```text
condition.Parse("request.verb = \"GET") panicked: runtime error: slice bounds out of range [:20] with length 19
condition.Parse("\"") panicked: runtime error: slice bounds out of range [:2] with length 1
```
A `<Condition>request.verb = "GET</Condition>` in a bundle crashes `transpile` in the same way.

## Impact
A typo in a condition crashes CI with a stack trace and no pointer to the offending flow. Any future caller that parses conditions at request time would turn this into a remote crash.

## Recommendation
Return `fmt.Errorf("unterminated string literal at %d", i)` when the closing quote is missing, and unescape `\"` and `\\` inside literals. Keep `FuzzConditionParseNeverPanics` running in CI.
