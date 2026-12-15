package transpiler

import (
	"encoding/json"
	"fmt"
	"strings"

	"caddygee/internal/idtokenbind"
)

// caddyJSONServer is the Caddy JSON schema for a single HTTP server.
type caddyJSONServer struct {
	Listen []string         `json:"listen"`
	Routes []caddyJSONRoute `json:"routes,omitempty"`
}

// caddyJSONRoute is a single Caddy route in JSON format.
type caddyJSONRoute struct {
	Match  []json.RawMessage `json:"match,omitempty"`
	Handle []json.RawMessage `json:"handle"`
	// Terminal prevents subsequent routes from matching when this one matches.
	Terminal bool `json:"terminal,omitempty"`
}

// EmitJSON serialises a CaddyConfig to the Caddy admin API JSON format.
func EmitJSON(cfg *CaddyConfig) ([]byte, error) {
	servers := make(map[string]*caddyJSONServer, len(cfg.Servers))
	for key, srv := range cfg.Servers {
		jsonSrv, err := serverToJSON(srv)
		if err != nil {
			return nil, fmt.Errorf("server %q: %w", key, err)
		}
		servers[key] = jsonSrv
	}

	envelope := map[string]any{
		"apps": map[string]any{
			"http": map[string]any{
				"servers": servers,
			},
		},
	}
	return json.MarshalIndent(envelope, "", "  ")
}

func serverToJSON(srv *Server) (*caddyJSONServer, error) {
	out := &caddyJSONServer{Listen: srv.Listen}
	for _, route := range srv.Routes {
		jr, err := routeToJSON(route)
		if err != nil {
			return nil, err
		}
		out.Routes = append(out.Routes, jr)
	}
	return out, nil
}

func routeToJSON(route *Route) (caddyJSONRoute, error) {
	jr := caddyJSONRoute{Terminal: true}

	// Build matcher set.
	if route.Matcher != nil {
		if len(route.Matcher.Unsupported) > 0 {
			return jr, fmt.Errorf("condition not translatable: %s", strings.Join(route.Matcher.Unsupported, "; "))
		}
		if route.Matcher.HasConstraints() {
			raw, err := json.Marshal(route.Matcher.MatcherSet())
			if err != nil {
				return jr, err
			}
			jr.Match = []json.RawMessage{raw}
		}
	}

	// Build handler chain.
	for _, h := range route.Handlers {
		raw, err := handlerToJSON(h)
		if err != nil {
			return jr, fmt.Errorf("handler %q: %w", h.ModuleID(), err)
		}
		jr.Handle = append(jr.Handle, raw)
	}

	return jr, nil
}

func handlerToJSON(h Handler) (json.RawMessage, error) {
	switch v := h.(type) {
	case FlowStateHandler:
		return flowStateJSON(v)

	case PolicyHandler:
		if name := moduleShortName(v.Module); name == "unknown" || name == "" {
			return nil, fmt.Errorf("policy %q: no gateway module for this policy", v.PolicyName)
		}
		// Merge the module ID into the policy's own config object.
		var m map[string]any
		if err := json.Unmarshal(v.Config, &m); err != nil {
			m = map[string]any{}
		}
		// Extract just the module suffix (e.g. "assign_message").
		m["handler"] = moduleShortName(v.Module)
		return json.MarshalIndent(m, "", "  ")

	case GoogleAuthHandler:
		header, err := idtokenbind.AuthHeader(v.Header)
		if err != nil {
			return nil, fmt.Errorf("target Authentication HeaderName: %w", err)
		}
		m := map[string]any{"handler": "google_auth", "audience": v.Audience}
		if header != idtokenbind.HeaderAuthorization {
			m["header"] = header
		}
		return json.Marshal(m)

	case RewriteHandler:
		if v.StripPathPrefix == "" {
			return nil, nil
		}
		return json.Marshal(map[string]any{
			"handler":           "rewrite",
			"strip_path_prefix": v.StripPathPrefix,
		})

	case ReverseProxyHandler:
		if err := validUpstreamURL(v.Upstream); err != nil {
			return nil, fmt.Errorf("target URL: %w", err)
		}
		host := stripScheme(v.Upstream)
		isHTTPS := strings.HasPrefix(v.Upstream, "https://")
		if isHTTPS && !strings.Contains(host, ":") {
			host = host + ":443"
		}
		if isHTTPS {
			return json.Marshal(map[string]any{
				"handler": "reverse_proxy",
				"upstreams": []map[string]string{
					{"dial": host},
				},
				"transport": map[string]any{
					"protocol": "http",
					"tls":      map[string]any{},
				},
			})
		}
		return json.Marshal(map[string]any{
			"handler": "reverse_proxy",
			"upstreams": []map[string]string{
				{"dial": host},
			},
		})

	case StaticResponseHandler:
		return json.Marshal(map[string]any{
			"handler":     "static_response",
			"status_code": v.StatusCode,
			"body":        v.Body,
		})

	case SubrouteHandler:
		routes := make([]caddyJSONRoute, 0, len(v.Routes))
		for _, r := range v.Routes {
			jr, err := routeToJSON(r)
			if err != nil {
				return nil, err
			}
			routes = append(routes, jr)
		}
		return json.Marshal(map[string]any{"handler": "subroute", "routes": routes})

	case ConditionalHandler:
		inner, err := handlerToJSON(v.Inner)
		if err != nil {
			return nil, fmt.Errorf("conditional inner handler: %w", err)
		}
		return json.Marshal(map[string]any{
			"handler":   "when",
			"condition": v.Condition,
			"inner":     json.RawMessage(inner),
		})

	default:
		return nil, fmt.Errorf("unknown handler type %T", h)
	}
}

// moduleShortName extracts the last segment of a dot-delimited module ID.
// "http.handlers.reverse_proxy" → "reverse_proxy"
func moduleShortName(id string) string {
	parts := splitLast(id, '.')
	return parts
}

func splitLast(s string, sep byte) string {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == sep {
			return s[i+1:]
		}
	}
	return s
}

// stripScheme removes https:// or http:// prefix for use as a dial address.
func stripScheme(u string) string {
	for _, prefix := range []string{"https://", "http://"} {
		if len(u) > len(prefix) && u[:len(prefix)] == prefix {
			return u[len(prefix):]
		}
	}
	return u
}

func flowStateJSON(v FlowStateHandler) (json.RawMessage, error) {
	m := map[string]string{"handler": "flow_state"}
	if v.BasePath != "" {
		m["base_path"] = v.BasePath
	}
	return json.Marshal(m)
}
