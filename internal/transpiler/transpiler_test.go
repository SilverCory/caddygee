package transpiler_test

import (
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
)

func loadSimpleBundle(t *testing.T) *apigee.Bundle {
	t.Helper()
	bundle, err := apigee.ParseBundle(testdataPath("simple"))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	return bundle
}

func TestTranspile_Simple(t *testing.T) {
	bundle := loadSimpleBundle(t)
	cfg, err := transpiler.Transpile(bundle, transpiler.Options{ListenAddress: ":2015"})
	if err != nil {
		t.Fatalf("Transpile: %v", err)
	}
	if len(cfg.Servers) == 0 {
		t.Fatal("expected at least one server")
	}
	srv := cfg.Servers["srv0"]
	if srv == nil {
		t.Fatal("expected srv0")
	}
	if len(srv.Listen) == 0 || srv.Listen[0] != ":2015" {
		t.Errorf("listen: %v", srv.Listen)
	}
	// One route for the endpoint, with the 2 named flows nested in it.
	if len(srv.Routes) != 1 {
		t.Fatalf("expected 1 endpoint route, got %d", len(srv.Routes))
	}
	var flows int
	for _, h := range srv.Routes[0].Handlers {
		if s, ok := h.(transpiler.SubrouteHandler); ok {
			flows = len(s.Routes)
		}
	}
	if flows < 2 {
		t.Errorf("expected at least 2 nested flow routes, got %d", flows)
	}
}

func TestTranspile_PreFlowSteps(t *testing.T) {
	bundle := &apigee.Bundle{
		Policies: map[string]apigee.Policy{
			"SetCorrelationID": {
				Name: "SetCorrelationID",
				Type: "AssignMessage",
				AssignMessage: &apigee.AssignMessage{
					Set: apigee.MessageMutation{
						Headers: []apigee.Header{{Name: "X-Correlation-ID", Value: "test-id"}},
					},
				},
			},
		},
		ProxyEndpoints: []apigee.ProxyEndpoint{
			{
				Name:                "default",
				HTTPProxyConnection: apigee.HTTPProxyConnection{BasePath: "/v1"},
				PreFlow: apigee.PreFlow{
					Request: apigee.StepList{
						Steps: []apigee.Step{{Name: "SetCorrelationID"}},
					},
				},
			},
		},
		TargetEndpoints: []apigee.TargetEndpoint{
			{
				Name:                 "default",
				HTTPTargetConnection: apigee.HTTPTargetConnection{URL: "https://backend.internal"},
			},
		},
	}

	cfg, err := transpiler.Transpile(bundle, transpiler.Options{ListenAddress: ":443"})
	if err != nil {
		t.Fatalf("Transpile: %v", err)
	}

	srv := cfg.Servers["srv0"]
	if srv == nil {
		t.Fatal("expected srv0")
	}

	// There must be at least one route containing the AssignMessage handler for the PreFlow step.
	found := false
	for _, route := range srv.Routes {
		for _, h := range route.Handlers {
			if ph, ok := h.(transpiler.PolicyHandler); ok {
				if ph.Module == "http.handlers.assign_message" {
					found = true
				}
			}
		}
	}
	if !found {
		t.Error("expected PreFlow AssignMessage handler in routes, not found")
	}
}

func TestTranspile_DefaultListenAddress(t *testing.T) {
	bundle := &apigee.Bundle{
		Policies:       map[string]apigee.Policy{},
		ProxyEndpoints: []apigee.ProxyEndpoint{{Name: "default"}},
		TargetEndpoints: []apigee.TargetEndpoint{
			{Name: "default", HTTPTargetConnection: apigee.HTTPTargetConnection{URL: "https://backend.internal"}},
		},
	}

	cfg, err := transpiler.Transpile(bundle, transpiler.Options{})
	if err != nil {
		t.Fatalf("Transpile: %v", err)
	}
	srv := cfg.Servers["srv0"]
	if srv == nil {
		t.Fatal("expected srv0")
	}
	if len(srv.Listen) == 0 || srv.Listen[0] != ":443" {
		t.Errorf("listen: got %v, want [:443]", srv.Listen)
	}
}

func TestTranspile_ServiceCalloutPolicy(t *testing.T) {
	bundle := &apigee.Bundle{
		Policies: map[string]apigee.Policy{
			"CallAuth": {
				Name: "CallAuth",
				Type: "ServiceCallout",
				ServiceCallout: &apigee.ServiceCallout{
					Response:             "authResponse",
					HTTPTargetConnection: apigee.HTTPTargetConnection{URL: "https://auth.internal/validate"},
				},
			},
		},
		ProxyEndpoints: []apigee.ProxyEndpoint{
			{
				Name: "default",
				Flows: []apigee.Flow{
					{
						Name:      "AuthFlow",
						Condition: `request.verb = "POST"`,
						Request: apigee.StepList{
							Steps: []apigee.Step{{Name: "CallAuth"}},
						},
					},
				},
			},
		},
		TargetEndpoints: []apigee.TargetEndpoint{
			{Name: "default", HTTPTargetConnection: apigee.HTTPTargetConnection{URL: "https://backend.internal"}},
		},
	}

	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "json", ListenAddress: ":443"})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	if !strings.Contains(out, "service_callout") {
		t.Errorf("JSON output missing service_callout; got:\n%s", out)
	}
}
