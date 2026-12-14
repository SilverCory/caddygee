package apigeecompat

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// JWTClaim is a claim a verify_jwt token must carry, from Apigee's
// <AdditionalClaims><Claim name type array ref>value</Claim>.
type JWTClaim struct {
	Name string `json:"name"`
	// Type is "string" (the default), "number" or "boolean".
	Type string `json:"type,omitempty"`
	// Array requires the claim to be a JSON array holding exactly Values, in
	// any order.
	Array bool `json:"array,omitempty"`
	// Values are the expected values. Exactly one is allowed unless Array.
	Values []string `json:"values,omitempty"`
	// Ref names a flow variable holding the expected value instead of Values.
	// For an array claim, a string variable is split on commas.
	Ref string `json:"ref,omitempty"`
}

func (v *VerifyJWT) validateClaimConfig() error {
	pairs := []struct{ name, lit, ref string }{
		{"issuer", v.Issuer, v.IssuerRef},
		{"audience", v.Audience, v.AudienceRef},
		{"subject", v.Subject, v.SubjectRef},
	}
	for _, p := range pairs {
		if p.lit != "" && p.ref != "" {
			return fmt.Errorf("%s and %s_ref are mutually exclusive", p.name, p.name)
		}
	}
	for i := range v.Claims {
		c := &v.Claims[i]
		if c.Name == "" {
			return errors.New("claim name is required")
		}
		if c.Type == "" {
			c.Type = "string"
		}
		switch c.Type {
		case "string", "number", "boolean":
		default:
			return fmt.Errorf("claim %q: unsupported type %q (string, number or boolean)", c.Name, c.Type)
		}
		if (c.Ref == "") == (len(c.Values) == 0) {
			return fmt.Errorf("claim %q: exactly one of a value or a ref is required", c.Name)
		}
		if !c.Array && len(c.Values) > 1 {
			return fmt.Errorf("claim %q: several values need array", c.Name)
		}
		for _, val := range c.Values {
			if _, err := parseClaimValue(c.Type, val); err != nil {
				return fmt.Errorf("claim %q: %w", c.Name, err)
			}
		}
	}
	return nil
}

// checkClaims enforces the ref'd issuer and audience, the subject and the
// additional claims.
func (v *VerifyJWT) checkClaims(r *http.Request, claims map[string]any) error {
	fs, _ := GetFlowState(r.Context())
	resolve := func(ref string) (string, error) {
		val := resolveVar(ref, r, fs)
		if val == "" {
			return "", fmt.Errorf("variable %q is not set", ref)
		}
		return val, nil
	}
	if v.IssuerRef != "" {
		want, err := resolve(v.IssuerRef)
		if err != nil {
			return err
		}
		if iss, _ := claims["iss"].(string); iss != want {
			return errors.New("issuer mismatch")
		}
	}
	if v.AudienceRef != "" {
		want, err := resolve(v.AudienceRef)
		if err != nil {
			return err
		}
		if !claimMatchesAudience(claims["aud"], want) {
			return errors.New("audience mismatch")
		}
	}
	wantSub := v.Subject
	if v.SubjectRef != "" {
		var err error
		if wantSub, err = resolve(v.SubjectRef); err != nil {
			return err
		}
	}
	if wantSub != "" {
		if sub, _ := claims["sub"].(string); sub != wantSub {
			return errors.New("subject mismatch")
		}
	}
	for _, c := range v.Claims {
		want := c.Values
		if c.Ref != "" {
			var err error
			if want, err = claimRefValues(c, r, fs); err != nil {
				return err
			}
		}
		if !claimEquals(c, claims[c.Name], want) {
			return fmt.Errorf("claim %q mismatch", c.Name)
		}
	}
	return nil
}

// claimRefValues resolves a claim's ref to its expected values.
func claimRefValues(c JWTClaim, r *http.Request, fs *FlowState) ([]string, error) {
	var vals []string
	var raw any
	if fs != nil && !strings.HasPrefix(strings.ToLower(c.Ref), "request.") {
		raw = fs.Get(c.Ref)
	}
	switch x := raw.(type) {
	case []any:
		for _, e := range x {
			vals = append(vals, flowValueString(e))
		}
	case []string:
		vals = append(vals, x...)
	default:
		s := resolveVar(c.Ref, r, fs)
		if s == "" {
			break
		}
		if c.Array {
			for _, p := range strings.Split(s, ",") {
				vals = append(vals, strings.TrimSpace(p))
			}
		} else {
			vals = []string{s}
		}
	}
	if len(vals) == 0 || (!c.Array && len(vals) != 1) {
		return nil, fmt.Errorf("claim %q: variable %q is not set or not a single value", c.Name, c.Ref)
	}
	return vals, nil
}

// claimEquals reports whether the token's claim value got equals want, with
// the claim's type. Types must match exactly: "1" is not the number 1.
func claimEquals(c JWTClaim, got any, want []string) bool {
	if !c.Array {
		return len(want) == 1 && scalarClaimEquals(c.Type, got, want[0])
	}
	arr, ok := got.([]any)
	if !ok || len(arr) != len(want) {
		return false
	}
	used := make([]bool, len(arr))
	for _, w := range want {
		found := false
		for i, g := range arr {
			if !used[i] && scalarClaimEquals(c.Type, g, w) {
				used[i], found = true, true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func scalarClaimEquals(typ string, got any, want string) bool {
	w, err := parseClaimValue(typ, want)
	if err != nil {
		return false
	}
	switch typ {
	case "number":
		g, ok := got.(float64)
		return ok && g == w.(float64)
	case "boolean":
		g, ok := got.(bool)
		return ok && g == w.(bool)
	default:
		g, ok := got.(string)
		return ok && g == w.(string)
	}
}

func parseClaimValue(typ, s string) (any, error) {
	switch typ {
	case "number":
		f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
		if err != nil {
			return nil, fmt.Errorf("%q is not a number", s)
		}
		return f, nil
	case "boolean":
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return nil, fmt.Errorf("%q is not a boolean", s)
	}
	return s, nil
}

// parseJWTClaimArgs parses the arguments of a verify_jwt claim subdirective:
//
//	claim <name> <type> [array] value <value>...
//	claim <name> <type> [array] ref <variable>
func parseJWTClaimArgs(args []string) (JWTClaim, error) {
	usage := errors.New("claim: want <name> <type> [array] value <value>... or <name> <type> [array] ref <variable>")
	if len(args) < 4 {
		return JWTClaim{}, usage
	}
	c := JWTClaim{Name: args[0], Type: args[1]}
	rest := args[2:]
	if rest[0] == "array" {
		c.Array = true
		rest = rest[1:]
	}
	if len(rest) < 2 {
		return JWTClaim{}, usage
	}
	switch rest[0] {
	case "value":
		c.Values = rest[1:]
	case "ref":
		if len(rest) != 2 {
			return JWTClaim{}, usage
		}
		c.Ref = rest[1]
	default:
		return JWTClaim{}, usage
	}
	return c, nil
}
