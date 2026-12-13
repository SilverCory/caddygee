# CLI-17: `deploy --insecure` sends the ID token in clear text to any host, not just loopback

| Field | Detail |
|---|---|
| Severity | Informational |
| Confidence | Confirmed (reproduced) |
| Component | caddygee-cli deploy (`internal/deployclient`) |
| Location | `internal/deployclient/client.go:64-77`, `cmd/caddygee/deploy.go:79` |
| Affects | release |
| Attacker | Network observer between a pipeline and the gateway, when `--insecure` has been left in a pipeline |
| CWE | CWE-319 Cleartext Transmission of Sensitive Information |
| Status | Open |

## Summary
The flag help says `--insecure` is for "local testing only", but `New` accepts `http://` with any host. A flag copied from a local script into CI sends a replayable ID token, valid for the gateway's audience until it expires, over the network in clear text.

## Details
`case u.Scheme == "http" && insecure:` (`client.go:71`) has no host check.

## Reproduction
`TestSecurity_CLI17_InsecureOnlyForLoopback` (`internal/deployclient/security_cli2_test.go`): `New("http://gateway.example.com/deploy", ts, true)` and `http://10.0.0.5:8080/deploy` both succeed.

## Impact
Anyone who sees the request can replay the token to `/deploy` and deploy as the pipeline until the token expires. This needs a misconfigured pipeline.

## Recommendation
With `--insecure`, accept only `localhost`, `127.0.0.0/8` and `::1`. Allow other hosts only behind a separate, loudly named flag, or not at all. Regression test: the test above.
