package apigeecompat

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"go.uber.org/zap"

	"caddygee/internal/dialguard"
)

func init() {
	caddy.RegisterModule(new(VerifyJWT))
	httpcaddyfile.RegisterHandlerDirective("verify_jwt", parseVerifyJWTCaddyfile)
}

// VerifyJWT is the verify_jwt Caddy module.
// It verifies a Bearer JWT from the Authorization header and stores the decoded
// claims as flow variables named jwt.<policy_name>.decoded.claim.<claimName>.
//
// Supports RS256 and RS512 with either a static PEM public key or a JWKS URI.
// On failure it writes a 401 response and does NOT call the next handler.
type VerifyJWT struct {
	// Algorithm is "RS256" or "RS512".
	Algorithm string `json:"algorithm"`
	// PublicKey is a PEM-encoded RSA public key (used when JWKSURI is empty).
	PublicKey string `json:"public_key,omitempty"`
	// JWKSURI is the URL of a JSON Web Key Set endpoint.
	JWKSURI string `json:"jwks_uri,omitempty"`
	// Issuer, if non-empty, must match the "iss" claim.
	Issuer string `json:"issuer,omitempty"`
	// Audience, if non-empty, must match the "aud" claim.
	Audience string `json:"audience,omitempty"`
	// IssuerRef, AudienceRef and SubjectRef name flow variables holding the
	// expected iss, aud and sub, resolved per request. An unset variable
	// rejects the token.
	IssuerRef   string `json:"issuer_ref,omitempty"`
	AudienceRef string `json:"audience_ref,omitempty"`
	// Subject, if non-empty, must equal the "sub" claim.
	Subject    string `json:"subject,omitempty"`
	SubjectRef string `json:"subject_ref,omitempty"`
	// Claims must each be present in the token with the configured value.
	Claims []JWTClaim `json:"claims,omitempty"`
	// PolicyName is used to namespace the claim flow variables.
	PolicyName string `json:"policy_name"`

	rsaKey      *rsa.PublicKey
	jwksMu      sync.RWMutex
	jwksKeys    *jose.JSONWebKeySet
	jwksFetched time.Time
	logger      *zap.Logger
	jwksClient  *http.Client
}

// CaddyModule returns the Caddy module metadata.
func (*VerifyJWT) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.verify_jwt",
		New: func() caddy.Module { return new(VerifyJWT) },
	}
}

// Provision parses and validates configuration.
func (v *VerifyJWT) Provision(ctx caddy.Context) error {
	v.logger = ctx.Logger()
	if v.PolicyName == "" {
		return fmt.Errorf("verify_jwt: policy_name is required")
	}
	if v.Algorithm == "" {
		v.Algorithm = "RS256"
	}
	switch strings.ToUpper(v.Algorithm) {
	case "RS256", "RS512":
	default:
		return fmt.Errorf("verify_jwt: unsupported algorithm %q (RS256 and RS512 supported)", v.Algorithm)
	}
	if v.PublicKey == "" && v.JWKSURI == "" {
		return fmt.Errorf("verify_jwt: one of public_key or jwks_uri is required")
	}
	if v.PublicKey != "" {
		key, err := parseRSAPublicKey(v.PublicKey)
		if err != nil {
			return fmt.Errorf("verify_jwt: %w", err)
		}
		v.rsaKey = key
	}
	if err := v.validateClaimConfig(); err != nil {
		return fmt.Errorf("verify_jwt: %w", err)
	}
	// C3: provisioned HTTP client with timeout for JWKS fetches.
	guard, err := dialguard.FromEnv()
	if err != nil {
		return fmt.Errorf("verify_jwt: %w", err)
	}
	v.jwksClient = &http.Client{
		Timeout:   10 * time.Second,
		Transport: guard.HTTPTransport(),
		// jwks_uri is checked when the fragment is deployed; a redirect would
		// fetch from a URL nobody checked, possibly over plain http (AUTH-15).
		CheckRedirect: func(*http.Request, []*http.Request) error { return errJWKSRedirect },
	}
	return nil
}

var errJWKSRedirect = errors.New("jwks_uri redirected; set jwks_uri to the final URL")

// ServeHTTP verifies the JWT and populates flow variables, then calls next.
func (v *VerifyJWT) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	rawToken, ok := singleBearer(r)
	if !ok {
		debugLog(r, v.logger, "verify_jwt: rejected — no single bearer token",
			zap.String("policy", v.PolicyName))
		return v.unauthorized(w, "missing or malformed Authorization header")
	}

	key, err := v.resolveKey(rawToken)
	if err != nil {
		debugLog(r, v.logger, "verify_jwt: rejected — key resolution failed",
			zap.String("policy", v.PolicyName), zap.Error(err))
		return v.unauthorized(w, "JWT validation failed")
	}

	alg := jose.SignatureAlgorithm(strings.ToUpper(v.Algorithm))
	tok, err := jwt.ParseSigned(rawToken, []jose.SignatureAlgorithm{alg})
	if err != nil {
		debugLog(r, v.logger, "verify_jwt: rejected — parse failed",
			zap.String("policy", v.PolicyName), zap.Error(err))
		return v.unauthorized(w, "JWT validation failed")
	}

	var claims map[string]any
	if err := tok.Claims(key, &claims); err != nil {
		debugLog(r, v.logger, "verify_jwt: rejected — signature invalid",
			zap.String("policy", v.PolicyName), zap.Error(err))
		return v.unauthorized(w, "JWT validation failed")
	}

	now := time.Now()

	// Validate standard claims.
	if v.Issuer != "" {
		if iss, _ := claims["iss"].(string); iss != v.Issuer {
			debugLog(r, v.logger, "verify_jwt: rejected — issuer mismatch",
				zap.String("policy", v.PolicyName),
				zap.String("got", iss), zap.String("want", v.Issuer))
			return v.unauthorized(w, "JWT validation failed")
		}
	}
	// C2: enforce audience when configured.
	if v.Audience != "" {
		if !claimMatchesAudience(claims["aud"], v.Audience) {
			debugLog(r, v.logger, "verify_jwt: rejected — audience mismatch",
				zap.String("policy", v.PolicyName),
				zap.Any("got", claims["aud"]), zap.String("want", v.Audience))
			return v.unauthorized(w, "JWT validation failed")
		}
	}
	if err := v.checkClaims(r, claims); err != nil {
		debugLog(r, v.logger, "verify_jwt: rejected — claim check failed",
			zap.String("policy", v.PolicyName), zap.Error(err))
		return v.unauthorized(w, "JWT validation failed")
	}
	// M1: enforce not-before.
	if nbf, ok := claims["nbf"]; ok {
		if n, ok := nbf.(float64); ok {
			if now.Before(time.Unix(int64(n), 0)) {
				debugLog(r, v.logger, "verify_jwt: rejected — token not yet valid",
					zap.String("policy", v.PolicyName))
				return v.unauthorized(w, "JWT is not yet valid")
			}
		}
	}
	if exp, ok := claims["exp"]; ok {
		switch e := exp.(type) {
		case float64:
			if time.Unix(int64(e), 0).Before(now) {
				debugLog(r, v.logger, "verify_jwt: rejected — token expired",
					zap.String("policy", v.PolicyName))
				return v.unauthorized(w, "JWT is expired")
			}
		}
	}

	// Store claims as flow variables.
	if fs, ok := GetFlowState(r.Context()); ok {
		prefix := "jwt." + v.PolicyName + ".decoded.claim."
		for k, val := range claims {
			fs.Set(prefix+k, val)
		}
	}

	sub, _ := claims["sub"].(string)
	debugLog(r, v.logger, "verify_jwt: accepted",
		zap.String("policy", v.PolicyName),
		zap.String("sub", sub),
		zap.String("iss", fmt.Sprintf("%v", claims["iss"])),
	)
	return next.ServeHTTP(w, r)
}

func (v *VerifyJWT) unauthorized(w http.ResponseWriter, reason string) error {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": reason})
	return nil
}

// resolveKey returns the verification key — either the static RSA key or one
// fetched from the JWKS endpoint.
func (v *VerifyJWT) resolveKey(rawToken string) (any, error) {
	if v.rsaKey != nil {
		return v.rsaKey, nil
	}
	return v.fetchJWKSKey(rawToken)
}

// fetchJWKSKey fetches (and caches for 5 minutes) the JWKS and picks the key
// that matches the token's "kid" header, or the first RS key if no kid.
func (v *VerifyJWT) fetchJWKSKey(rawToken string) (any, error) {
	v.jwksMu.RLock()
	ks := v.jwksKeys
	fetched := v.jwksFetched
	v.jwksMu.RUnlock()

	if ks == nil || time.Since(fetched) > 5*time.Minute {
		v.jwksMu.Lock()
		defer v.jwksMu.Unlock()
		// Double-check after acquiring write lock.
		if v.jwksKeys == nil || time.Since(v.jwksFetched) > 5*time.Minute {
			resp, err := v.jwksClient.Get(v.JWKSURI)
			if err != nil {
				return nil, fmt.Errorf("fetching JWKS: %w", err)
			}
			defer resp.Body.Close()
			var fresh jose.JSONWebKeySet
			if err := json.NewDecoder(resp.Body).Decode(&fresh); err != nil {
				return nil, fmt.Errorf("decoding JWKS: %w", err)
			}
			v.jwksKeys = &fresh
			v.jwksFetched = time.Now()
		}
		ks = v.jwksKeys
	}

	// Parse the kid from the token header.
	tok, err := jose.ParseSigned(rawToken, []jose.SignatureAlgorithm{
		jose.SignatureAlgorithm(strings.ToUpper(v.Algorithm)),
	})
	if err != nil {
		return nil, fmt.Errorf("parsing token header: %w", err)
	}

	var kid string
	if len(tok.Signatures) > 0 {
		kid = tok.Signatures[0].Header.KeyID
	}

	if kid != "" {
		keys := ks.Key(kid)
		if len(keys) > 0 {
			return keys[0].Key, nil
		}
		return nil, fmt.Errorf("no key with kid %q in JWKS", kid)
	}

	// No kid — use first RSA key.
	for _, k := range ks.Keys {
		if _, ok := k.Key.(*rsa.PublicKey); ok {
			return k.Key, nil
		}
	}
	return nil, fmt.Errorf("no RSA key found in JWKS")
}

// claimMatchesAudience checks the "aud" claim against the configured audience.
// The aud claim may be a string or a []interface{} (JSON array of strings).
func claimMatchesAudience(aud any, want string) bool {
	switch v := aud.(type) {
	case string:
		return v == want
	case []interface{}:
		for _, a := range v {
			if s, ok := a.(string); ok && s == want {
				return true
			}
		}
	}
	return false
}

func parseRSAPublicKey(pemStr string) (*rsa.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parsing public key: %w", err)
	}
	rsaKey, ok := pub.(*rsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key is not an RSA public key")
	}
	return rsaKey, nil
}

// singleBearer returns the bearer token, and false unless the request has
// exactly one Authorization header holding one token. With several, only one
// could be verified and the others would reach the upstream unchecked.
func singleBearer(r *http.Request) (string, bool) {
	vals := r.Header.Values("Authorization")
	if len(vals) != 1 || !strings.HasPrefix(vals[0], "Bearer ") {
		return "", false
	}
	tok := vals[0][len("Bearer "):]
	if tok == "" || strings.ContainsAny(tok, " \t,") {
		return "", false
	}
	return tok, true
}

func parseVerifyJWTCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var v VerifyJWT
	for h.Next() {
		_ = h.RemainingArgs()
		for h.NextBlock(0) {
			switch h.Val() {
			case "algorithm":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				v.Algorithm = h.Val()
			case "public_key":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				v.PublicKey = h.Val()
			case "jwks_uri":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				v.JWKSURI = h.Val()
			case "issuer":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				v.Issuer = h.Val()
			case "audience":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				v.Audience = h.Val()
			case "policy_name":
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				v.PolicyName = h.Val()
			case "issuer_ref", "audience_ref", "subject", "subject_ref":
				name := h.Val()
				if !h.NextArg() {
					return nil, h.ArgErr()
				}
				val := h.Val()
				if h.NextArg() {
					return nil, h.ArgErr()
				}
				switch name {
				case "issuer_ref":
					v.IssuerRef = val
				case "audience_ref":
					v.AudienceRef = val
				case "subject":
					v.Subject = val
				case "subject_ref":
					v.SubjectRef = val
				}
			case "claim":
				c, err := parseJWTClaimArgs(h.RemainingArgs())
				if err != nil {
					return nil, h.Err(err.Error())
				}
				v.Claims = append(v.Claims, c)
			default:
				return nil, h.Errf("unrecognised subdirective %q", h.Val())
			}
		}
	}
	return &v, nil
}

// Interface guards.
var (
	_ caddy.Module                = (*VerifyJWT)(nil)
	_ caddy.Provisioner           = (*VerifyJWT)(nil)
	_ caddyhttp.MiddlewareHandler = (*VerifyJWT)(nil)
	_ caddyfile.Unmarshaler       = (*VerifyJWT)(nil)
)

// UnmarshalCaddyfile satisfies the interface.
func (v *VerifyJWT) UnmarshalCaddyfile(d *caddyfile.Dispenser) error { return nil }
