package condition

import (
	"fmt"
	"strings"
)

// CheckRequestVariable rejects request variables the gateway can't resolve, so
// a condition or extraction on them fails closed instead of reading "".
func CheckRequestVariable(name string) error {
	lower := strings.ToLower(name)
	if !strings.HasPrefix(lower, "request.") {
		return nil
	}
	switch lower {
	case "request.verb", "request.path", "request.uri", "request.querystring", "request.url.path":
		return nil
	}
	for _, pfx := range []string{"request.header.", "request.queryparam."} {
		if strings.HasPrefix(lower, pfx) && len(lower) > len(pfx) {
			return nil
		}
	}
	return fmt.Errorf("unsupported variable %q", name)
}

// builtinNamespaces are Apigee variable namespaces the gateway doesn't
// populate beyond the names CheckExtractSource allows. The response doesn't
// exist when a request step runs.
var builtinNamespaces = []string{
	"response", "message", "error", "fault", "is", "proxy", "client", "target",
	"system", "organization", "environment", "apiproxy", "apiproduct", "app",
	"developer", "router", "virtualhost", "current", "messageid", "servicecallout",
	"loadbalancing", "ratelimit", "oauthv2accesstoken", "oauthv2authcode",
}

// CheckExtractSource rejects a variable ExtractVariables can't read exactly
// in a request flow: a built-in the gateway doesn't set would read as "", or
// as a flow variable of the same name.
func CheckExtractSource(name string) error {
	if name == "" {
		return fmt.Errorf("variable name is empty")
	}
	lower := strings.ToLower(name)
	switch lower {
	case "proxy.pathsuffix", "proxy.basepath", "client.ip", "environment.name":
		return nil
	}
	if strings.HasPrefix(lower, "request.") {
		return CheckRequestVariable(name)
	}
	ns, _, _ := strings.Cut(lower, ".")
	for _, b := range builtinNamespaces {
		if ns == b || lower == "request" {
			return fmt.Errorf("variable %q can't be read by the gateway's extract_vars", name)
		}
	}
	return nil
}
