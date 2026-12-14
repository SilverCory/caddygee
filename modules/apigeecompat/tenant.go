package apigeecompat

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"caddygee/internal/idtokenbind"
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

// AudienceOrigin returns the key an ID token audience is owned and compared
// by: https:// and its normalised host. Scheme, port, case and a trailing dot
// are dropped, because the token is bound to the host alone.
func AudienceOrigin(audience string) (string, error) {
	h, err := idtokenbind.AudienceHost(audience)
	if err != nil {
		return "", err
	}
	return "https://" + h, nil
}

// checkAudienceBinding requires a request carrying the gateway's ID token for
// audience to go to that audience's own host, over HTTPS. It gives an early
// error at provision time; idtokenbind enforces the same when sending.
// CADDYGEE_BYPASS_IDTOKEN, which only issues a fixed test token, also allows
// plain HTTP.
func checkAudienceBinding(target, audience string) error {
	aud, err := idtokenbind.AudienceHost(audience)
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
	if h, err := idtokenbind.NormalizeHost(u.Hostname()); err != nil || h != aud {
		return fmt.Errorf("audience %q names a different host from target %q", audience, target)
	}
	return nil
}
