package transpiler

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"strings"

	"caddygee/internal/apigee"
)

// verifyJWTConfig is the JSON shape consumed by verify_jwt.
type verifyJWTConfig struct {
	Algorithm   string           `json:"algorithm"`
	PublicKey   string           `json:"public_key,omitempty"`
	JWKSURI     string           `json:"jwks_uri,omitempty"`
	Issuer      string           `json:"issuer,omitempty"`
	Audience    string           `json:"audience,omitempty"`
	IssuerRef   string           `json:"issuer_ref,omitempty"`
	AudienceRef string           `json:"audience_ref,omitempty"`
	Subject     string           `json:"subject,omitempty"`
	SubjectRef  string           `json:"subject_ref,omitempty"`
	Claims      []verifyJWTClaim `json:"claims,omitempty"`
	PolicyName  string           `json:"policy_name"`
}

// verifyJWTClaim is the JSON shape of one verify_jwt claim.
type verifyJWTClaim struct {
	Name   string   `json:"name"`
	Type   string   `json:"type,omitempty"`
	Array  bool     `json:"array,omitempty"`
	Values []string `json:"values,omitempty"`
	Ref    string   `json:"ref,omitempty"`
}

// buildVerifyJWTConfig maps a VerifyJWT policy. Any element, attribute or
// variant verify_jwt can't enforce fails the transpile, so no check the policy
// asks for is dropped.
func buildVerifyJWTConfig(pol apigee.Policy) (verifyJWTConfig, error) {
	vj := pol.VerifyJWT
	cfg := verifyJWTConfig{Algorithm: strings.TrimSpace(vj.Algorithm), PolicyName: pol.Name}
	fail := func(format string, a ...any) (verifyJWTConfig, error) {
		return verifyJWTConfig{}, fmt.Errorf(format, a...)
	}

	for _, o := range vj.Other {
		return fail("<%s> is not supported by the gateway", o.XMLName.Local)
	}
	for _, p := range vj.Properties {
		if strings.TrimSpace(p.Inner) != "" || len(p.Attrs) > 0 {
			return fail("<Properties> is not supported by the gateway")
		}
	}
	switch strings.ToLower(strings.TrimSpace(vj.IgnoreUnresolvedVariables)) {
	case "", "false":
	default:
		return fail("<IgnoreUnresolvedVariables>%s</IgnoreUnresolvedVariables> is not supported: unresolved variables always reject the token", vj.IgnoreUnresolvedVariables)
	}

	if len(vj.PublicKey) != 1 {
		return fail("needs exactly one <PublicKey>")
	}
	pk := vj.PublicKey[0]
	if len(pk.Attrs) > 0 {
		return fail("<PublicKey %s> is not supported", pk.Attrs[0].Name.Local)
	}
	for _, o := range pk.Other {
		return fail("<PublicKey><%s> is not supported by the gateway", o.XMLName.Local)
	}
	if len(pk.Value)+len(pk.JWKS) != 1 {
		return fail("<PublicKey> needs exactly one <Value> or <JWKS>")
	}
	if len(pk.Value) == 1 {
		v := pk.Value[0]
		if v.Ref != "" || len(v.Attrs) > 0 || len(v.Children) > 0 {
			return fail("<PublicKey><Value> must hold the PEM key itself: ref and other attributes are not supported")
		}
		cfg.PublicKey = strings.TrimSpace(v.Text)
	} else {
		j := pk.JWKS[0]
		if len(j.Attrs) > 0 {
			return fail("<JWKS %s> is not supported: use a literal uri", j.Attrs[0].Name.Local)
		}
		if strings.TrimSpace(j.Text) != "" || len(j.Children) > 0 {
			return fail("<JWKS> content is not supported: use a literal uri attribute")
		}
		cfg.JWKSURI = strings.TrimSpace(j.URI)
	}

	var err error
	if cfg.Issuer, cfg.IssuerRef, err = jwtValueOrRef("Issuer", vj.Issuer); err != nil {
		return fail("%v", err)
	}
	if cfg.Audience, cfg.AudienceRef, err = jwtValueOrRef("Audience", vj.Audience); err != nil {
		return fail("%v", err)
	}
	if cfg.Subject, cfg.SubjectRef, err = jwtValueOrRef("Subject", vj.Subject); err != nil {
		return fail("%v", err)
	}

	if len(vj.AdditionalClaims) > 1 {
		return fail("<AdditionalClaims> appears more than once")
	}
	for _, ac := range vj.AdditionalClaims {
		if len(ac.Attrs) > 0 {
			return fail("<AdditionalClaims %s> is not supported", ac.Attrs[0].Name.Local)
		}
		for _, o := range ac.Other {
			return fail("<AdditionalClaims><%s> is not supported", o.XMLName.Local)
		}
		if len(ac.Claims) == 0 {
			return fail("<AdditionalClaims> has no <Claim>")
		}
		for _, c := range ac.Claims {
			claim, err := jwtClaim(c)
			if err != nil {
				return fail("%v", err)
			}
			cfg.Claims = append(cfg.Claims, claim)
		}
	}
	return cfg, nil
}

// jwtValueOrRef reads an optional element holding text or a ref attribute.
func jwtValueOrRef(name string, vals []apigee.XMLValue) (value, ref string, err error) {
	switch len(vals) {
	case 0:
		return "", "", nil
	case 1:
	default:
		return "", "", fmt.Errorf("<%s> appears more than once", name)
	}
	v := vals[0]
	if len(v.Attrs) > 0 {
		return "", "", fmt.Errorf("<%s %s> is not supported", name, v.Attrs[0].Name.Local)
	}
	if len(v.Children) > 0 {
		return "", "", fmt.Errorf("<%s> can't contain elements", name)
	}
	value, ref = strings.TrimSpace(v.Text), strings.TrimSpace(v.Ref)
	switch {
	case value != "" && ref != "":
		return "", "", fmt.Errorf("<%s> has both a value and a ref", name)
	case value == "" && ref == "":
		return "", "", fmt.Errorf("<%s> is empty", name)
	}
	return value, ref, nil
}

func jwtClaim(c apigee.JWTClaim) (verifyJWTClaim, error) {
	name := strings.TrimSpace(c.Name)
	if name == "" {
		return verifyJWTClaim{}, fmt.Errorf("<Claim> needs a name")
	}
	where := fmt.Sprintf("<Claim name=%q>", name)
	if len(c.Attrs) > 0 {
		return verifyJWTClaim{}, fmt.Errorf("%s: attribute %s is not supported", where, xmlAttrName(c.Attrs[0]))
	}
	if len(c.Children) > 0 {
		return verifyJWTClaim{}, fmt.Errorf("%s can't contain elements", where)
	}
	claim := verifyJWTClaim{Name: name, Type: strings.TrimSpace(c.Type), Ref: strings.TrimSpace(c.Ref)}
	switch claim.Type {
	case "":
		claim.Type = "string"
	case "string", "number", "boolean":
	default:
		return verifyJWTClaim{}, fmt.Errorf("%s: type %q is not supported (string, number or boolean)", where, claim.Type)
	}
	switch strings.TrimSpace(c.Array) {
	case "", "false":
	case "true":
		claim.Array = true
	default:
		return verifyJWTClaim{}, fmt.Errorf("%s: array must be true or false", where)
	}
	text := strings.TrimSpace(c.Text)
	switch {
	case text != "" && claim.Ref != "":
		return verifyJWTClaim{}, fmt.Errorf("%s has both a value and a ref", where)
	case text == "" && claim.Ref == "":
		return verifyJWTClaim{}, fmt.Errorf("%s has no value or ref", where)
	case claim.Ref != "":
		return claim, nil
	}
	if claim.Array {
		for _, p := range strings.Split(text, ",") {
			if p = strings.TrimSpace(p); p == "" {
				return verifyJWTClaim{}, fmt.Errorf("%s: empty array element", where)
			}
			claim.Values = append(claim.Values, p)
		}
	} else {
		claim.Values = []string{text}
	}
	for _, v := range claim.Values {
		if err := checkClaimLiteral(claim.Type, v); err != nil {
			return verifyJWTClaim{}, fmt.Errorf("%s: %w", where, err)
		}
	}
	return claim, nil
}

func checkClaimLiteral(typ, v string) error {
	switch typ {
	case "number":
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			return fmt.Errorf("%q is not a number", v)
		}
	case "boolean":
		if v != "true" && v != "false" {
			return fmt.Errorf("%q is not true or false", v)
		}
	}
	return nil
}

func xmlAttrName(a xml.Attr) string {
	if a.Name.Space != "" {
		return a.Name.Space + ":" + a.Name.Local
	}
	return a.Name.Local
}
