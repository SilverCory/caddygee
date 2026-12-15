package transpiler_test

import (
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
)

func authHeaderBundle(t *testing.T, headerName string) string {
	t.Helper()
	auth := `<Authentication>`
	if headerName != "" {
		auth += `<HeaderName>` + headerName + `</HeaderName>`
	}
	auth += `<GoogleIDToken><Audience>https://orders.example.com</Audience></GoogleIDToken></Authentication>`
	return trn07WriteFiles(t, map[string]string{
		"proxies/default.xml": `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
		"targets/default.xml": `<TargetEndpoint name="default"><HTTPTargetConnection>` + auth +
			`<URL>https://orders.example.com</URL></HTTPTargetConnection></TargetEndpoint>`,
	})
}

func TestGoogleAuthHeaderNameCarriedToTheGateway(t *testing.T) {
	cases := []struct {
		headerName string
		want       []string
	}{
		{"", nil},
		{"Authorization", nil},
		{"X-Serverless-Authorization", []string{"X-Serverless-Authorization"}},
		{"x-serverless-authorization", []string{"X-Serverless-Authorization"}},
	}
	for _, c := range cases {
		t.Run(c.headerName, func(t *testing.T) {
			frag, err := trnFragment(t, authHeaderBundle(t, c.headerName))
			if err != nil {
				t.Fatal(err)
			}
			if got := trnHandlerValues(t, frag, "google_auth", "audience"); len(got) != 1 || got[0] != "https://orders.example.com" {
				t.Fatalf("google_auth audiences = %v\n%s", got, frag)
			}
			got := trnHandlerValues(t, frag, "google_auth", "header")
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Errorf("google_auth header = %v, want %v\n%s", got, c.want, frag)
			}

			bundle, err := apigee.ParseBundle(authHeaderBundle(t, c.headerName))
			if err != nil {
				t.Fatal(err)
			}
			js, err := transpiler.Emit(bundle, transpiler.Options{Format: "json"})
			if err != nil {
				t.Fatal(err)
			}
			if has := strings.Contains(js, `"header": "X-Serverless-Authorization"`) || strings.Contains(js, `"header":"X-Serverless-Authorization"`); has != (c.want != nil) {
				t.Errorf("JSON output header present = %v, want %v\n%s", has, c.want != nil, js)
			}
		})
	}
}

func TestGoogleAuthRefusesOtherHeaderNames(t *testing.T) {
	for _, name := range []string{"X-Forwarded-Authorization", "X-Debug", "Cookie"} {
		if frag, err := trnFragment(t, authHeaderBundle(t, name)); err == nil || !strings.Contains(err.Error(), "HeaderName") {
			t.Errorf("HeaderName %s: err = %v, want a refusal\n%s", name, err, frag)
		}
	}
}
