package transpiler

import (
	"encoding/json"
	"testing"
)

func TestNormaliseCondition(t *testing.T) {
	cases := map[string]string{
		"request.verb = \"GET\"":                           `request.verb = "GET"`,
		"(request.verb = \"GET\")":                         `request.verb = "GET"`,
		"( request.verb = \"GET\" )":                       `request.verb = "GET"`,
		"\n  (request.verb = \"GET\")\n\tand\n  x = \"1\"": `(request.verb = "GET") and x = "1"`,
		`(a = "1") and (b = "2")`:                          `(a = "1") and (b = "2")`,
		`((a = "1") and (b = "2"))`:                        `(a = "1") and (b = "2")`,
		"request.header.x = \"a  b\"":                      `request.header.x = "a  b"`,
		"request.header.x = \"a\n\tb\"":                    "request.header.x = \"a\n\tb\"",
		`(x = "(") or (y = ")")`:                           `(x = "(") or (y = ")")`,
		`(x = ")" or y = "(")`:                             `x = ")" or y = "("`,
		`proxy.pathsuffix ~~ "/users/\d+"`:                 `proxy.pathsuffix ~~ "/users/\d+"`,
		`x = "say \"a  b\""`:                               `x = "say \"a  b\""`,
		`x = 'it\'s  ok'`:                                  `x = 'it\'s  ok'`,
		"x = \"unterminated  (":                            "x = \"unterminated  (",
	}
	for in, want := range cases {
		if got := normaliseCondition(in); got != want {
			t.Errorf("normaliseCondition(%q) = %q, want %q", in, got, want)
		}
	}
}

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
