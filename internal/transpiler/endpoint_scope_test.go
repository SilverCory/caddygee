package transpiler_test

import (
	"encoding/json"
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
)

func scopeBundle(flows []apigee.Flow, postFlow []apigee.Step) *apigee.Bundle {
	return &apigee.Bundle{
		Policies: map[string]apigee.Policy{
			"CheckKey": {Name: "CheckKey", Type: "VerifyAPIKey", VerifyAPIKey: &apigee.VerifyAPIKeyPolicy{}},
		},
		ProxyEndpoints: []apigee.ProxyEndpoint{{
			Name:                "default",
			HTTPProxyConnection: apigee.HTTPProxyConnection{BasePath: "/orders"},
			PreFlow:             apigee.PreFlow{Request: apigee.StepList{Steps: []apigee.Step{{Name: "CheckKey"}}}},
			PostFlow:            apigee.PostFlow{Request: apigee.StepList{Steps: postFlow}},
			Flows:               flows,
		}},
		TargetEndpoints: []apigee.TargetEndpoint{{
			Name:                 "default",
			HTTPTargetConnection: apigee.HTTPTargetConnection{URL: "https://backend.internal"},
		}},
	}
}

func endpointRoute(t *testing.T, b *apigee.Bundle) (*transpiler.Route, []*transpiler.Route) {
	t.Helper()
	cfg, err := transpiler.Transpile(b, transpiler.Options{})
	if err != nil {
		t.Fatal(err)
	}
	routes := cfg.Servers["srv0"].Routes
	if len(routes) != 1 {
		t.Fatalf("got %d top-level routes, want 1 per proxy endpoint", len(routes))
	}
	r := routes[0]
	n := len(r.Handlers)
	if end, ok := r.Handlers[n-1].(transpiler.StaticResponseHandler); !ok || end.StatusCode != 404 {
		t.Fatalf("last handler is %#v, want a 404 so unhandled requests don't leave the proxy", r.Handlers[n-1])
	}
	flows, ok := r.Handlers[n-2].(transpiler.SubrouteHandler)
	if !ok {
		t.Fatalf("handler before the 404 is %T, want the nested flow routes", r.Handlers[n-2])
	}
	return r, flows.Routes
}

func TestEndpointRoute_ScopesPreFlowBeforeFlows(t *testing.T) {
	r, nested := endpointRoute(t, scopeBundle([]apigee.Flow{{Name: "All"}}, nil))

	if r.Matcher == nil || strings.Join(r.Matcher.Paths, " ") != "/orders /orders/*" {
		t.Errorf("endpoint matcher = %+v, want paths /orders /orders/*", r.Matcher)
	}
	if _, ok := r.Handlers[0].(transpiler.FlowStateHandler); !ok {
		t.Errorf("first handler is %T, want flow_state", r.Handlers[0])
	}
	if ph, ok := r.Handlers[1].(transpiler.PolicyHandler); !ok || ph.Module != "http.handlers.verify_api_key" {
		t.Errorf("second handler is %#v, want the PreFlow verify_api_key", r.Handlers[1])
	}
	if len(nested) != 1 {
		t.Fatalf("got %d nested routes, want the flow only (no PostFlow, so no fallback)", len(nested))
	}
	for _, h := range nested[0].Handlers {
		if _, ok := h.(transpiler.FlowStateHandler); ok {
			t.Error("nested flow route has flow_state, which would reset the PreFlow's flow variables")
		}
	}
}

func TestEndpointRoute_PreFlowOnlyReachesTarget(t *testing.T) {
	_, nested := endpointRoute(t, scopeBundle(nil, nil))
	if len(nested) != 1 {
		t.Fatalf("got %d nested routes, want 1 fallback", len(nested))
	}
	if _, ok := nested[0].Handlers[len(nested[0].Handlers)-1].(transpiler.ReverseProxyHandler); !ok {
		t.Errorf("fallback route doesn't end in reverse_proxy: %#v", nested[0].Handlers)
	}
}

func TestEndpointRoute_PostFlowIsFallback(t *testing.T) {
	_, nested := endpointRoute(t, scopeBundle([]apigee.Flow{{Name: "Get", Condition: `request.verb = "GET"`}}, []apigee.Step{{Name: "CheckKey"}}))
	if len(nested) != 2 || nested[1].Matcher != nil {
		t.Fatalf("want the flow then an unmatched PostFlow fallback, got %d routes", len(nested))
	}
}

func TestEmitCaddyfile_EndpointRoute(t *testing.T) {
	out, err := transpiler.Emit(scopeBundle([]apigee.Flow{{Name: "All"}}, nil), transpiler.Options{Format: "caddyfile", Fragment: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"@orders__endpoint_default {\n\t\tpath /orders\n\t\tpath /orders/*\n\t}",
		"route @orders__endpoint_default {\n\t\tflow_state {\n\t\t\tbase_path \"/orders\"\n\t\t}\n\t\tverify_api_key {",
		"policy_name CheckKey",
		"\n\t\troute {\n\t\t\turi strip_prefix /orders\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output missing %q:\n%s", want, out)
		}
	}
}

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
