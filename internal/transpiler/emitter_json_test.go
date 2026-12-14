package transpiler_test

import (
	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
	"encoding/json"
	"strings"
	"testing"
)

func TestEmitJSON_EndpointRoute(t *testing.T) {
	out, err := transpiler.Emit(scopeBundle([]apigee.Flow{{Name: "All"}}, nil), transpiler.Options{Format: "json"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Apps struct {
			HTTP struct {
				Servers map[string]struct {
					Routes []struct {
						Match    []map[string]any  `json:"match"`
						Handle   []json.RawMessage `json:"handle"`
						Terminal bool              `json:"terminal"`
					} `json:"routes"`
				} `json:"servers"`
			} `json:"http"`
		} `json:"apps"`
	}
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatal(err)
	}
	routes := cfg.Apps.HTTP.Servers["srv0"].Routes
	if len(routes) != 1 || len(routes[0].Match) != 1 || !routes[0].Terminal {
		t.Fatalf("want one terminal route matched on the base path, got %s", out)
	}
	var handlers []string
	for _, h := range routes[0].Handle {
		var v struct{ Handler string }
		_ = json.Unmarshal(h, &v)
		handlers = append(handlers, v.Handler)
	}
	if got := strings.Join(handlers, ","); got != "flow_state,verify_api_key,subroute,static_response" {
		t.Errorf("handlers = %s, want flow_state,verify_api_key,subroute,static_response", got)
	}
}

func TestEmitJSON_Simple(t *testing.T) {
	bundle := loadSimpleBundle(t)
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "json", ListenAddress: ":2015"})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if !json.Valid([]byte(out)) {
		t.Fatalf("output is not valid JSON:\n%s", out)
	}
	// Must contain the Caddy admin API envelope keys.
	if !strings.Contains(out, `"apps"`) {
		t.Error("JSON missing 'apps' key")
	}
	if !strings.Contains(out, `"http"`) {
		t.Error("JSON missing 'http' key")
	}
	if !strings.Contains(out, `"servers"`) {
		t.Error("JSON missing 'servers' key")
	}
	// Must contain the upstream.
	if !strings.Contains(out, "backend-service.internal") {
		t.Error("JSON missing upstream address")
	}
}
