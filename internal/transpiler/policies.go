package transpiler

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"caddygee/internal/apigee"
)

// neverSkipTypes are policy types that authenticate, authorise or protect
// against malicious input, or that can run arbitrary checks (shared flows and
// code callouts). Dropping one would open the proxy, so --skip-policy refuses.
var neverSkipTypes = map[string]bool{
	"AccessControl":               true,
	"BasicAuthentication":         true,
	"ConcurrentRatelimit":         true,
	"DecodeJWS":                   true,
	"DecodeJWT":                   true,
	"DeleteOAuthV1Info":           true,
	"DeleteOAuthV2Info":           true,
	"ExtensionCallout":            true,
	"FlowCallout":                 true,
	"GenerateJWS":                 true,
	"GenerateJWT":                 true,
	"GenerateSAMLAssertion":       true,
	"GetOAuthV1Info":              true,
	"GetOAuthV2Info":              true,
	"HMAC":                        true,
	"JavaCallout":                 true,
	"JSONThreatProtection":        true,
	"LDAP":                        true,
	"MessageValidation":           true,
	"OASValidation":               true,
	"OAuthV1":                     true,
	"OAuthV2":                     true,
	"PythonScript":                true,
	"Quota":                       true,
	"RaiseFault":                  true,
	"RegularExpressionProtection": true,
	"RevokeOAuthV2":               true,
	"SAMLAssertion":               true,
	"SanitizeModelResponse":       true,
	"SanitizeUserPrompt":          true,
	"SetOAuthV2Info":              true,
	"SOAPMessageValidation":       true,
	"SpikeArrest":                 true,
	"ValidateSAMLAssertion":       true,
	"VerifyAPIKey":                true,
	"VerifyGoogleIDToken":         true,
	"VerifyIAM":                   true,
	"VerifyJWS":                   true,
	"VerifyJWT":                   true,
	"XMLThreatProtection":         true,
}

// policyNamePattern is the character set Apigee allows in a policy name.
var policyNamePattern = regexp.MustCompile(`^[A-Za-z0-9._$% -]{1,255}$`)

// mapCtx carries what mapping a bundle needs, and collects the problems that
// make it untranslatable so they can be reported together.
type mapCtx struct {
	bundle      *apigee.Bundle
	opts        Options
	skip        map[string]bool
	skipped     map[string]bool
	unsupported map[string]error // policy name → why it can't run
	missing     map[string]bool  // Step names with no policy
	// matcherNames holds the matcher names in use across endpoints.
	matcherNames map[string]bool
}

func newMapCtx(bundle *apigee.Bundle, opts Options) (*mapCtx, error) {
	mc := &mapCtx{
		bundle:       bundle,
		opts:         opts,
		skip:         map[string]bool{},
		skipped:      map[string]bool{},
		unsupported:  map[string]error{},
		missing:      map[string]bool{},
		matcherNames: map[string]bool{},
	}
	for name, pol := range bundle.Policies {
		if !policyNamePattern.MatchString(name) || pol.Name != name {
			return nil, fmt.Errorf("policy name %q may only contain letters, digits, spaces and ._$%%-", name)
		}
	}
	for _, name := range opts.SkipPolicies {
		pol, ok := bundle.Policies[name]
		switch {
		case !ok:
			return nil, fmt.Errorf("--skip-policy %q: the bundle has no policy with that name", name)
		case neverSkipTypes[pol.Type]:
			return nil, fmt.Errorf("--skip-policy %q: %s policies affect security and can't be skipped", name, pol.Type)
		case isSupportedType(pol.Type):
			return nil, fmt.Errorf("--skip-policy %q: the gateway supports %s policies; only unsupported policies can be skipped", name, pol.Type)
		}
		mc.skip[name] = true
	}
	return mc, nil
}

// supportedTypes are the policy types mapPolicyToHandler translates.
var supportedTypes = map[string]bool{
	"AssignMessage": true, "ServiceCallout": true, "Javascript": true, "RaiseFault": true,
	"VerifyJWT": true, "VerifyGoogleIDToken": true, "SpikeArrest": true, "CORS": true,
	"VerifyAPIKey": true, "ExtractVariables": true, "Quota": true, "KeyValueMapOperations": true,
}

func isSupportedType(t string) bool { return supportedTypes[t] }

// steps maps the policies of steps, leaving out skipped ones.
func (mc *mapCtx) steps(steps []apigee.Step, phase string) []Handler {
	var hs []Handler
	for _, s := range steps {
		if h := mc.step(s, phase); h != nil {
			hs = append(hs, h)
		}
	}
	return hs
}

func (mc *mapCtx) step(step apigee.Step, phase string) Handler {
	name := strings.TrimSpace(step.Name)
	pol, ok := mc.bundle.Policies[name]
	if !ok {
		mc.missing[name] = true
		return nil
	}
	h, err := mapPolicyToHandler(pol, mc.bundle, phase)
	if err != nil {
		if errors.Is(err, errUnsupportedType) && mc.skip[name] {
			mc.skipped[name] = true
			return nil
		}
		mc.unsupported[name] = err
		return nil
	}
	if step.Condition != "" {
		cond := normaliseCondition(step.Condition)
		// when evaluates a response step's condition before the upstream is
		// called, so it can't see the response.
		if phase == "response" && responseVarPattern.MatchString(cond) {
			mc.unsupported[name] = fmt.Errorf("response step condition %q reads the response, which the gateway can't evaluate before the upstream is called", cond)
			return nil
		}
		return ConditionalHandler{Condition: cond, Inner: h}
	}
	return h
}

var responseVarPattern = regexp.MustCompile(`(?i)(^|[^A-Za-z0-9_.])(response|message|error)\.`)

// err reports every policy the gateway can't run and every Step that names
// no policy.
func (mc *mapCtx) err() error {
	var lines []string
	for name, err := range mc.unsupported {
		pol := mc.bundle.Policies[name]
		switch {
		case neverSkipTypes[pol.Type]:
			lines = append(lines, fmt.Sprintf("policy %q (%s): %v; it affects security and can't be skipped", name, pol.Type, err))
		case errors.Is(err, errUnsupportedType):
			lines = append(lines, fmt.Sprintf("policy %q (%s): %v; drop it with --skip-policy %s if it has no security effect", name, pol.Type, err, quoteFlag(name)))
		default:
			lines = append(lines, fmt.Sprintf("policy %q (%s): %v", name, pol.Type, err))
		}
	}
	for name := range mc.missing {
		lines = append(lines, fmt.Sprintf("step %q names no policy in the bundle", name))
	}
	if len(lines) == 0 {
		return nil
	}
	sort.Strings(lines)
	return fmt.Errorf("the gateway can't run this bundle as written:\n  %s", strings.Join(lines, "\n  "))
}

func (mc *mapCtx) skippedNames() []string {
	var names []string
	for name := range mc.skipped {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func quoteFlag(s string) string {
	if strings.ContainsAny(s, " $%") {
		return "'" + s + "'"
	}
	return s
}
