# SYS-13: Every tenant is served from one browser origin, and tenant responses can set cookies for other tenants' paths and run script against their APIs

| Field | Detail |
|---|---|
| Severity | Medium |
| Confidence | Confirmed (gateway behaviour reproduced; browser impact follows from the same-origin policy) |
| Component | Gateway site block, `reverse_proxy` response handling, tenant routing on one host |
| Location | `internal/transpiler/merger.go:29-52` (one site block for all tenants), `cmd/caddygee-server/ownership.go:258-265` |
| Affects | release |
| Attacker | Tenant with deploy rights, or anyone controlling a tenant's upstream or a reflected HTML response on it |
| CWE | CWE-1385 Missing Origin Validation; CWE-565 Reliance on Cookies without Validation; CWE-79 (as an enabler) |
| Status | Open |

## Summary
Tenants are separated by path prefix on one host, so for a browser they are one origin. Nothing in the gateway strips or scopes `Set-Cookie`, and nothing restricts the content types or headers tenant upstreams return. A tenant's response can set cookies with `Path=/` or another tenant's prefix, and an HTML page it serves runs script with same-origin access: `fetch("/orders/…", {credentials: "include"})` sends the user's cookies for that path and the script can read the response, since no CORS check applies within an origin. Script can also read non-`HttpOnly` cookies and the shared `localStorage` of every tenant's web UI on the host.

## Details
- The gateway's own credentials are header-based (`X-Api-Key`, `Authorization`), which browsers don't attach on their own, so gateway policies aren't directly bypassed. The risk is to tenants whose upstreams or browser clients use cookies or storage: sessions, CSRF tokens, OAuth state, anything a web front end behind the gateway keeps. `verify_api_key` can also read a key from a flow variable, which an `extract_vars` policy can fill from a cookie.
- Cookie tossing: a cookie the attacker sets for `/orders` takes precedence over a victim's `Path=/` cookie of the same name, enabling session fixation and CSRF-token overwrite.
- The CORS module (POL-16) only governs cross-origin callers; it doesn't separate tenants on the same origin.

## Reproduction
`TestSecurity_SYS13_TenantCannotSetCookiesOrScriptForOtherTenants` (`integration/security_sys2_test.go`) deploys tenant A at `/orders` and an attacker at `/evil` whose upstream answers `Set-Cookie: session=…; Path=/`, `Set-Cookie: orders_session=…; Path=/orders` and an HTML page that fetches `/orders/list` with credentials. `GET /evil/page` through the gateway returns both cookies unchanged and the page as `text/html` with no Content-Security-Policy. Not run in a browser.

## Impact
Any tenant can read or act on other tenants' cookie- or storage-authenticated APIs as a signed-in user who opens its page, and can fix or overwrite their cookies. Severity depends on tenants having browser-facing, cookie-based flows; the docs don't say they must not.

## Recommendation
Preferred: give each project its own host (for example `<project>.gateway.example.com`), and match tenant routes on host as well as path. Otherwise harden responses in the server block, outside tenant control: drop or rewrite `Set-Cookie` whose `Path` isn't under the tenant's claimed prefixes and refuse `Domain`; add `Content-Security-Policy: sandbox` (or `default-src 'none'`) and `X-Content-Type-Options: nosniff` to tenant responses; and document that tenants must not rely on cookies or browser storage on the shared host. Keep the test, which asserts the cookie scoping and the sandbox header.
