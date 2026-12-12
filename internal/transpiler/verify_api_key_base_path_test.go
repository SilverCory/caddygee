package transpiler

import (
	"encoding/json"
	"testing"
)

func TestSetVerifyAPIKeyBasePath(t *testing.T) {
	vak := PolicyHandler{Module: "http.handlers.verify_api_key", Config: json.RawMessage(`{"api_key_ref":"request.header.x-api-key"}`)}
	other := PolicyHandler{Module: "http.handlers.quota", Config: json.RawMessage(`{}`)}
	routes := []*Route{{Handlers: []Handler{FlowStateHandler{}, vak, ConditionalHandler{Condition: "x", Inner: vak}, other}}}

	setVerifyAPIKeyBasePath(routes, "/orders/")

	h := routes[0].Handlers
	for _, got := range []PolicyHandler{h[1].(PolicyHandler), h[2].(ConditionalHandler).Inner.(PolicyHandler)} {
		var cfg verifyAPIKeyConfig
		if err := json.Unmarshal(got.Config, &cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.BasePath != "/orders" || cfg.APIKeyRef != "request.header.x-api-key" {
			t.Errorf("config = %+v, want base_path /orders and the original api_key_ref", cfg)
		}
	}
	if string(h[3].(PolicyHandler).Config) != `{}` {
		t.Errorf("quota config changed: %s", h[3].(PolicyHandler).Config)
	}

	setVerifyAPIKeyBasePath(routes, "")
	var cfg verifyAPIKeyConfig
	_ = json.Unmarshal(routes[0].Handlers[1].(PolicyHandler).Config, &cfg)
	if cfg.BasePath != "/" {
		t.Errorf("empty endpoint base path: got %q, want /", cfg.BasePath)
	}
}
