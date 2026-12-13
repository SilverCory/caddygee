package transpiler_test

import (
	"net/http"
	"testing"
)

func TestSecurity_TRN15_NoRouteRuleStopsRouting(t *testing.T) {
	cases := map[string]struct {
		flows, rules string
	}{
		"conditional NoRoute, no flows": {
			rules: `<RouteRule name="none"><Condition>request.header.x-noroute = "1"</Condition></RouteRule>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>`,
		},
		"conditional NoRoute, in a flow": {
			flows: `<Flows><Flow name="get"><Condition>request.verb = "GET"</Condition></Flow></Flows>`,
			rules: `<RouteRule name="none"><Condition>request.header.x-noroute = "1"</Condition></RouteRule>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>`,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			backend := trn07Backend(t, "backend")
			dir := trn07WriteFiles(t, map[string]string{
				"proxies/default.xml": `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>` + c.flows + c.rules + `
</ProxyEndpoint>`,
				"targets/default.xml": `<TargetEndpoint name="default"><HTTPTargetConnection><URL>` + backend.URL + `</URL></HTTPTargetConnection></TargetEndpoint>`,
			})
			frag, err := trnFragment(t, dir)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			url := trnServe(t, frag)
			if resp, body := trn07Get(t, url+"/orders/x", map[string]string{"X-Noroute": "1"}); resp.StatusCode != http.StatusOK || body != "" {
				t.Errorf("%s: matching NoRoute rule: status %d body %q, want 200 with no backend call", name, resp.StatusCode, body)
			}
			if _, body := trn07Get(t, url+"/orders/x", nil); body != "backend:" {
				t.Errorf("%s: other requests: body %q, want the backend's", name, body)
			}
		})
	}
}

func TestSecurity_TRN15_UnconditionalNoRouteHidesLaterRules(t *testing.T) {
	backend := trn07Backend(t, "backend")
	dir := trn07WriteFiles(t, map[string]string{
		"proxies/default.xml": `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
<RouteRule name="none"/>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
		"targets/default.xml": `<TargetEndpoint name="default"><HTTPTargetConnection><URL>` + backend.URL + `</URL></HTTPTargetConnection></TargetEndpoint>`,
	})
	frag, err := trnFragment(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, body := trn07Get(t, trnServe(t, frag)+"/orders/x", nil); body == "backend:" {
		t.Error("a request reached the target of a RouteRule after an unconditional NoRoute rule")
	}
}
