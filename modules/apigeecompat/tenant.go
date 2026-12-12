package apigeecompat

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// TenantVar is the Caddy variable holding the project that owns the route
// handling a request. caddygee-server sets it in the handle block it wraps
// around each tenant's fragment, and fragments can't set variables, so
// modules can scope their data to it.
const TenantVar = "caddygee_project"

// tenantProject returns the project that owns the current route, or "" when
// the route wasn't deployed through caddygee-server.
func tenantProject(r *http.Request) string {
	s, _ := caddyhttp.GetVar(r.Context(), TenantVar).(string)
	return s
}

// reservedFlowPrefixes are flow variables set by the gateway itself, which
// data from a tenant's KVM must not overwrite.
var reservedFlowPrefixes = []string{
	"environment.", "verifyapikey.", "jwt.", "apiproduct.", "client.",
	"request.", "response.", "proxy.", "system.", "message.", "google_idtoken.",
}

func reservedFlowVar(name string) bool {
	lower := strings.ToLower(name)
	for _, p := range reservedFlowPrefixes {
		if strings.HasPrefix(lower, p) {
			return true
		}
	}
	return false
}

// AudienceOrigin returns the scheme, host and port an ID token audience names,
// in lower case. An audience is bound to the service at that origin.
func AudienceOrigin(audience string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(audience))
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") {
		return "", fmt.Errorf("audience %q must be an http(s) URL", audience)
	}
	return strings.ToLower(u.Scheme + "://" + u.Host), nil
}

// checkAudienceBinding requires a request carrying the gateway's ID token for
// audience to go to that audience's own host, over HTTPS. Otherwise the token
// could be sent anywhere and replayed against the service it names.
// CADDYGEE_BYPASS_IDTOKEN, which only issues a fixed test token, also allows
// plain HTTP.
func checkAudienceBinding(target, audience string) error {
	aud, err := AudienceOrigin(audience)
	if err != nil {
		return err
	}
	u, err := url.Parse(target)
	if err != nil || u.Host == "" || strings.ContainsAny(u.Host, "{}") {
		return fmt.Errorf("target %q must have a fixed host when an audience is set", target)
	}
	if u.Scheme != "https" && os.Getenv("CADDYGEE_BYPASS_IDTOKEN") != "1" {
		return fmt.Errorf("target %q must use https when an audience is set", target)
	}
	if !strings.EqualFold(u.Hostname(), mustHostname(aud)) {
		return fmt.Errorf("audience %q names a different host from target %q", audience, target)
	}
	return nil
}

func mustHostname(origin string) string {
	u, _ := url.Parse(origin)
	return u.Hostname()
}
