package apigeecompat

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
	"google.golang.org/api/idtoken"
)

func init() {
	caddy.RegisterModule(new(VerifyGoogleIDToken))
	httpcaddyfile.RegisterHandlerDirective("verify_google_idtoken", parseVerifyGoogleIDTokenCaddyfile)
}

// VerifyGoogleIDToken is the verify_google_idtoken Caddy module.
// It verifies an inbound Google OIDC ID token (the kind produced by google_auth
// or Cloud Run service-to-service auth) using Google's public JWKS endpoint.
//
// On success it stores email, sub, and hd into flow state as
// google_idtoken.<policy_name>.email / .sub / .hd, and removes the
// Authorization header unless ForwardToken is set.
// On failure it writes a 401 response and does NOT call the next handler. A
// caller whose email is not allowed gets a 403.
type VerifyGoogleIDToken struct {
	// PolicyName namespaces the flow variables set on success.
	PolicyName string `json:"policy_name"`
	// Audience is this service's own Cloud Run URL — the expected aud claim.
	Audience string `json:"audience"`
	// AllowedEmails lists the caller emails allowed, compared
	// case-insensitively. An entry "*@<domain>" allows every email at exactly
	// that domain. Required: anyone can mint a token for any audience.
	AllowedEmails []string `json:"allowed_emails,omitempty"`
	// ForwardToken keeps the verified token in the Authorization header for
	// the next handlers. By default it is removed, because its audience is
	// the gateway, so an upstream holding it could replay it to the gateway.
	ForwardToken bool `json:"forward_token,omitempty"`

	logger  *zap.Logger
	exact   map[string]bool
	domains map[string]bool
}

// googleIDTokenValidate is the token validation function. Replaced in unit tests.
// When CADDYGEE_BYPASS_IDTOKEN=1 the validator short-circuits: any non-empty
// bearer token is accepted and the raw token value is used as the email claim.
// This is ONLY for integration testing — never set this in production.
var googleIDTokenValidate = func(ctx context.Context, token, audience string) (email, sub, hd string, err error) {
	if os.Getenv("CADDYGEE_BYPASS_IDTOKEN") == "1" {
		return token, token, "", nil
	}
	payload, verr := idtoken.Validate(ctx, token, audience)
	if verr != nil {
		return "", "", "", verr
	}
	email, _ = payload.Claims["email"].(string)
	sub = payload.Subject
	hd, _ = payload.Claims["hd"].(string)
	return email, sub, hd, nil
}

// CaddyModule returns the Caddy module metadata.
func (*VerifyGoogleIDToken) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.verify_google_idtoken",
		New: func() caddy.Module { return new(VerifyGoogleIDToken) },
	}
}

// Provision validates configuration.
func (v *VerifyGoogleIDToken) Provision(ctx caddy.Context) error {
	v.logger = ctx.Logger()
	if v.PolicyName == "" {
		return fmt.Errorf("verify_google_idtoken: policy_name is required")
	}
	if v.Audience == "" {
		return fmt.Errorf("verify_google_idtoken: audience is required")
	}
	if len(v.AllowedEmails) == 0 {
		return fmt.Errorf("verify_google_idtoken: allowed_emails is required: without it any Google account can call")
	}
	v.exact, v.domains = map[string]bool{}, map[string]bool{}
	for _, e := range v.AllowedEmails {
		local, domain, err := splitAllowedEmail(e)
		if err != nil {
			return fmt.Errorf("verify_google_idtoken: allowed_emails %q: %w", e, err)
		}
		if local == "*" {
			v.domains[domain] = true
		} else {
			v.exact[local+"@"+domain] = true
		}
	}
	return nil
}

// splitAllowedEmail splits an allowlist entry, lowercased, into its local part
// ("*" for a whole-domain entry) and domain.
func splitAllowedEmail(e string) (local, domain string, err error) {
	e = strings.ToLower(strings.TrimSpace(e))
	local, domain, ok := strings.Cut(e, "@")
	if !ok || local == "" || domain == "" || strings.Contains(domain, "@") {
		return "", "", fmt.Errorf("not an email address or *@<domain>")
	}
	if strings.Contains(domain, "*") || (local != "*" && strings.Contains(local, "*")) {
		return "", "", fmt.Errorf("only a whole local part can be a wildcard, as in *@<domain>")
	}
	if strings.ContainsAny(e, " \t\r\n,") {
		return "", "", fmt.Errorf("contains whitespace or a comma")
	}
	return local, domain, nil
}

func (v *VerifyGoogleIDToken) emailAllowed(email string) bool {
	email = strings.ToLower(email)
	if v.exact[email] {
		return true
	}
	local, domain, ok := strings.Cut(email, "@")
	return ok && local != "" && !strings.Contains(domain, "@") && v.domains[domain]
}

// ServeHTTP verifies the Google OIDC ID token and populates flow variables.
func (v *VerifyGoogleIDToken) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	rawToken, ok := singleBearer(r)
	if !ok {
		debugLog(r, v.logger, "verify_google_idtoken: rejected — no single bearer token",
			zap.String("policy", v.PolicyName))
		return v.reject(w, http.StatusUnauthorized, "missing or malformed Authorization header")
	}

	email, sub, hd, err := googleIDTokenValidate(r.Context(), rawToken, v.Audience)
	if err != nil {
		debugLog(r, v.logger, "verify_google_idtoken: rejected — validation failed",
			zap.String("policy", v.PolicyName), zap.Error(err))
		return v.reject(w, http.StatusUnauthorized, "unauthorized")
	}

	if !v.emailAllowed(email) {
		debugLog(r, v.logger, "verify_google_idtoken: rejected — email not in allowlist",
			zap.String("policy", v.PolicyName), zap.String("email", email))
		return v.reject(w, http.StatusForbidden, "unauthorized")
	}

	if fs, ok := GetFlowState(r.Context()); ok {
		prefix := "google_idtoken." + v.PolicyName + "."
		fs.Set(prefix+"email", email)
		fs.Set(prefix+"sub", sub)
		fs.Set(prefix+"hd", hd)
	}
	if !v.ForwardToken {
		r.Header.Del("Authorization")
	}

	debugLog(r, v.logger, "verify_google_idtoken: accepted",
		zap.String("policy", v.PolicyName),
		zap.String("email", email),
	)
	return next.ServeHTTP(w, r)
}

func (v *VerifyGoogleIDToken) reject(w http.ResponseWriter, status int, reason string) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
	return nil
}

func parseVerifyGoogleIDTokenCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var v VerifyGoogleIDToken
	for h.Next() {
		_ = h.RemainingArgs()
		for h.NextBlock(0) {
			switch h.Val() {
			case "policy_name":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				v.PolicyName = h.Val()
			case "audience":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				v.Audience = h.Val()
			case "allowed_emails":
				args := h.RemainingArgs()
				if len(args) == 0 {
					return nil, h.ArgErr()
				}
				v.AllowedEmails = append(v.AllowedEmails, args...)
			case "forward_token":
				if h.NextArg() {
					return nil, h.ArgErr()
				}
				v.ForwardToken = true
			default:
				return nil, h.Errf("unrecognised subdirective %q", h.Val())
			}
		}
	}
	return &v, nil
}

// Interface guards.
var (
	_ caddy.Module                = (*VerifyGoogleIDToken)(nil)
	_ caddy.Provisioner           = (*VerifyGoogleIDToken)(nil)
	_ caddyhttp.MiddlewareHandler = (*VerifyGoogleIDToken)(nil)
	_ caddyfile.Unmarshaler       = (*VerifyGoogleIDToken)(nil)
)

// UnmarshalCaddyfile satisfies the interface.
func (v *VerifyGoogleIDToken) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { return nil }
