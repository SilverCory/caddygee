# POL-18: `service_callout` follows redirects to any host, so a redirecting callout target reaches internal services

| Field | Detail |
|---|---|
| Severity | Low |
| Confidence | Confirmed (reproduced) |
| Component | service_callout |
| Location | `modules/apigeecompat/service_callout.go:77-79`, `142-159` |
| Affects | master, fix/preflow-scope, #10, #11 |
| Attacker | operator of a callout target, or anyone who controls an open redirect on it |
| CWE | CWE-918 Server-Side Request Forgery |
| Status | Open |

## Summary
The callout uses `http.Client` with the default redirect policy, which follows up to 10 redirects to any scheme-valid URL. A callout to a legitimate external service that answers `302 Location: http://localhost:2019/config/` makes the gateway fetch the Caddy admin config and store it in `calloutResponse.content`, which proxies commonly copy into the response. Any destination check added for POL-02/SRV-01 would be bypassed the same way.

## Details
```go
s.client = &http.Client{
    Timeout: time.Duration(s.TimeoutSeconds) * time.Second,
}
```
No `CheckRedirect`. Go drops `Authorization` on redirects to a different domain, so the ID token itself is not forwarded cross-domain, but the response of the internal request is.

## Reproduction
`TestSecurity_POL18_CalloutDoesNotFollowRedirects` in `modules/apigeecompat/security_pol_test.go`: target server redirects to a second local server, the callout follows it and stores `{"admin":"config"}` in flow state.
```
CADDYGEE_SECURITY_RUN_OPEN=1 go test ./modules/apigeecompat/ -run TestSecurity_POL18
security_pol_test.go: service_callout followed a redirect to another host; content now in flow state: "{\"admin\":\"config\"}"
```

## Impact
Read-only SSRF from the gateway's network position (loopback admin API, deploy server, metadata endpoints that need no header) whenever a callout target redirects, including through an open redirect.

## Recommendation
Set `CheckRedirect` to return `http.ErrUseLastResponse` (Apigee ServiceCallout does not follow redirects by default), or re-validate each hop against the same destination rules as `target_url`. The test above guards it.
