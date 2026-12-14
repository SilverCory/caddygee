package transpiler_test

import (
	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
	_ "caddygee/modules/apigeecompat"
	"os"
	"path/filepath"
	"strings"
	"testing"

	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestSecurity_TRN02_UnsupportedOrMissingPolicyFailsTranspile(t *testing.T) {
	cases := map[string]string{
		"OAuthV2":              `<OAuthV2 name="P"><Operation>VerifyAccessToken</Operation></OAuthV2>`,
		"BasicAuthentication":  `<BasicAuthentication name="P"><Operation>Decode</Operation></BasicAuthentication>`,
		"AccessControl":        `<AccessControl name="P"><IPRules noRuleMatchAction="DENY"><MatchRule action="ALLOW"><SourceAddress mask="32">10.0.0.1</SourceAddress></MatchRule></IPRules></AccessControl>`,
		"JSONThreatProtection": `<JSONThreatProtection name="P"><ContainerDepth>5</ContainerDepth></JSONThreatProtection>`,
		"missing policy file":  "",
	}
	for name, xml := range cases {
		b := trnBundle{Base: "/orders", Policies: map[string]string{}}
		for _, cond := range []string{"", `<Condition>request.verb = "POST"</Condition>`} {
			b.PreFlow = `<Request><Step><Name>P</Name>` + cond + `</Step></Request>`
			if xml != "" {
				b.Policies["P"] = xml
			}
			frag, err := trnFragment(t, trnWriteBundle(t, b))
			if err == nil {
				t.Errorf("%s (condition %q): transpile succeeded and dropped the policy:\n%s", name, cond, frag)
			}
		}
	}
}

const trnLogPolicy = `<MessageLogging name="Log"><Syslog><Message>hi</Message></Syslog></MessageLogging>`

func trnTranspileSkip(t *testing.T, b trnBundle, skip ...string) (string, error) {
	t.Helper()
	bundle, err := apigee.ParseBundle(trnWriteBundle(t, b))
	if err != nil {
		t.Fatal(err)
	}
	return transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true, SkipPolicies: skip})
}

func TestSecurity_TRN02_SkipPolicyDropsNamedNonSecurityPolicy(t *testing.T) {
	b := trnBundle{
		Base:     "/orders",
		PreFlow:  `<Request><Step><Name>Log</Name></Step><Step><Name>Deny</Name><Condition>request.verb = "DELETE"</Condition></Step></Request>`,
		Flows:    `<Flow name="get"><Condition>request.verb = "GET"</Condition><Request><Step><Name>Log</Name></Step></Request></Flow>`,
		Policies: map[string]string{"Log": trnLogPolicy},
	}
	if _, err := trnTranspileSkip(t, b); err == nil || !strings.Contains(err.Error(), `--skip-policy Log`) {
		t.Fatalf("unsupported MessageLogging without --skip-policy: err = %v, want a hint to use --skip-policy", err)
	}
	frag, err := trnTranspileSkip(t, b, "Log")
	if err != nil {
		t.Fatalf("--skip-policy Log: %v", err)
	}
	if !strings.HasPrefix(frag, "# skipped: Log\n") {
		t.Errorf("fragment does not list the skipped policy:\n%s", frag)
	}
	if !strings.Contains(frag, "raise_fault") {
		t.Errorf("other policies were dropped too:\n%s", frag)
	}
	if _, err := trnAdapt(frag); err != nil {
		t.Errorf("fragment does not adapt: %v\n%s", err, frag)
	}
}

func TestSecurity_TRN02_SkipPolicyRefusesSecurityAndSupportedPolicies(t *testing.T) {
	cases := map[string]struct {
		xml, want string
	}{
		"OAuthV2":                 {`<OAuthV2 name="P"><Operation>VerifyAccessToken</Operation></OAuthV2>`, "can't be skipped"},
		"BasicAuthentication":     {`<BasicAuthentication name="P"/>`, "can't be skipped"},
		"AccessControl":           {`<AccessControl name="P"/>`, "can't be skipped"},
		"XMLThreatProtection":     {`<XMLThreatProtection name="P"/>`, "can't be skipped"},
		"RegularExpression":       {`<RegularExpressionProtection name="P"/>`, "can't be skipped"},
		"FlowCallout":             {`<FlowCallout name="P"><SharedFlowBundle>auth</SharedFlowBundle></FlowCallout>`, "can't be skipped"},
		"supported VerifyAPIKey":  {`<VerifyAPIKey name="P"><APIKey ref="request.header.x-api-key"/></VerifyAPIKey>`, "can't be skipped"},
		"supported AssignMessage": {`<AssignMessage name="P"/>`, "only unsupported policies"},
	}
	for name, c := range cases {
		b := trnBundle{
			Base:     "/orders",
			PreFlow:  `<Request><Step><Name>P</Name></Step></Request>`,
			Policies: map[string]string{"P": c.xml},
		}
		_, err := trnTranspileSkip(t, b, "P")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: --skip-policy P: err = %v, want %q", name, err, c.want)
		}
	}
	if _, err := trnTranspileSkip(t, trnBundle{Base: "/orders"}, "Nope"); err == nil {
		t.Errorf("--skip-policy naming no policy was accepted")
	}
}

func TestSecurity_TRN02_ErrorListsEveryUnrunnablePolicy(t *testing.T) {
	_, err := trnTranspileSkip(t, trnBundle{
		Base: "/orders",
		PreFlow: `<Request><Step><Name>OAuth-Verify</Name></Step><Step><Name>Log</Name></Step>` +
			`<Step><Name>Typo-Policy-Name</Name></Step></Request>`,
		Policies: map[string]string{
			"OAuth-Verify": `<OAuthV2 name="OAuth-Verify"><Operation>VerifyAccessToken</Operation></OAuthV2>`,
			"Log":          trnLogPolicy,
		},
	})
	if err == nil {
		t.Fatal("transpile succeeded")
	}
	for _, want := range []string{`"OAuth-Verify" (OAuthV2)`, `"Log" (MessageLogging)`, `step "Typo-Policy-Name" names no policy`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %s:\n%v", want, err)
		}
	}
}

func TestSecurity_TRN02_UnreadableJavascriptResourceFails(t *testing.T) {
	_, err := trnTranspileSkip(t, trnBundle{
		Base:     "/orders",
		PreFlow:  `<Request><Step><Name>JS</Name></Step></Request>`,
		Policies: map[string]string{"JS": `<Javascript name="JS"><ResourceURL>jsc://missing.js</ResourceURL></Javascript>`},
	})
	if err == nil {
		t.Fatal("a Javascript policy whose resource is missing was accepted")
	}
}

func TestSecurity_TRN19_ExtractVariablesDoesNotReadClientForOtherSources(t *testing.T) {
	cases := []struct {
		name, ev, cond, path string
		hdr                  map[string]string
	}{
		{
			name: "Source calloutResponse",
			ev: `<ExtractVariables name="EV"><Source>calloutResponse</Source><VariablePrefix>auth</VariablePrefix>
<Header name="X-Auth-Result"><Pattern>{ok}</Pattern></Header></ExtractVariables>`,
			cond: `auth.ok != "yes"`,
			path: "/orders/x",
			hdr:  map[string]string{"X-Auth-Result": "yes"},
		},
		{
			name: "Variable name",
			ev: `<ExtractVariables name="EV"><VariablePrefix>u</VariablePrefix>
<Variable name="jwt.VJ.decoded.claim.sub"><Pattern>/orders/{sub}</Pattern></Variable></ExtractVariables>`,
			cond: `u.sub != "admin"`,
			path: "/orders/admin",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			be := newTRNBackend(t, "be")
			url, ok := trnServeBundle(t, trnBundle{Base: "/orders", Target: be.URL,
				PreFlow:  `<Request><Step><Name>EV</Name></Step><Step><Name>Deny</Name><Condition>` + c.cond + `</Condition></Step></Request>`,
				Policies: map[string]string{"EV": c.ev}})
			if !ok {
				return
			}
			if code, body := trnDo(t, "GET", url+c.path, c.hdr); code != 401 {
				t.Errorf("a client-supplied value passed the check %q on a variable the policy extracts from elsewhere: %d %q", c.cond, code, body)
			}
		})
	}
}

func TestSecurity_AUTH05_GoogleIDTokenWithoutAllowlistFailsTranspile(t *testing.T) {
	out, err := authTranspile(t, "gidtoken_noallow")
	if err == nil && !strings.Contains(out, "allow_any_google_account") {
		t.Errorf("VerifyGoogleIDToken without <AllowedEmails> transpiled to an open policy that accepts any Google account:\n%s", out)
	}
}

const cliSecretMarker = "OUTSIDE_SECRET_7f3a"

// writeJSBundle writes <root>/b/apiproxy with one JavaScript policy using
// resourceURL, and a file outside the bundle holding cliSecretMarker.
func writeJSBundle(t *testing.T, resourceURL string) (bundleDir, outside string) {
	t.Helper()
	root := t.TempDir()
	outside = filepath.Join(root, "ci-secret.env")
	files := map[string]string{
		"ci-secret.env": "TOP_SECRET=" + cliSecretMarker + "\n",
		"b/apiproxy/proxies/default.xml": `<ProxyEndpoint name="default">
  <PreFlow><Request><Step><Name>JS-1</Name></Step></Request></PreFlow>
  <HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
  <RouteRules><RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule></RouteRules>
</ProxyEndpoint>`,
		"b/apiproxy/targets/default.xml": `<TargetEndpoint name="default"><HTTPTargetConnection><URL>https://example.com</URL></HTTPTargetConnection></TargetEndpoint>`,
		"b/apiproxy/policies/JS-1.xml":   `<Javascript name="JS-1"><ResourceURL>` + resourceURL + `</ResourceURL></Javascript>`,
		"b/apiproxy/resources/jsc/ok.js": "var ok = 1;\n",
	}
	for p, body := range files {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(root, "b"), outside
}

func transpileFragment(t *testing.T, dir string) string {
	t.Helper()
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true})
	if err != nil {
		// Refusing the bundle outright is an acceptable fix.
		return ""
	}
	return out
}

func TestJavascriptResource_InsideBundleStillWorks(t *testing.T) {
	dir, _ := writeJSBundle(t, "jsc://ok.js")
	if out := transpileFragment(t, dir); !strings.Contains(out, "var ok = 1;") {
		t.Errorf("a normal jsc resource was not embedded:\n%s", out)
	}
}

func TestExtractVariables_RequestSourcesStillWork(t *testing.T) {
	cases := []struct {
		name, ev, cond, path string
		hdr                  map[string]string
	}{
		{"no Source", `<ExtractVariables name="EV"><VariablePrefix>a</VariablePrefix>
<Header name="X-Item"><Pattern ignoreCase="true">item-{id}</Pattern></Header></ExtractVariables>`,
			`a.id != "7"`, "/orders/x", map[string]string{"X-Item": "item-7"}},
		{"Source request", `<ExtractVariables name="EV"><Source clearPayload="false">request</Source><VariablePrefix>a</VariablePrefix>
<Header name="X-Item"><Pattern>item-{id}</Pattern></Header></ExtractVariables>`,
			`a.id != "7"`, "/orders/x", map[string]string{"X-Item": "item-7"}},
		{"Source message", `<ExtractVariables name="EV"><DisplayName>EV</DisplayName><Source>message</Source><VariablePrefix>a</VariablePrefix>
<Header name="X-Item"><Pattern>item-{id}</Pattern></Header></ExtractVariables>`,
			`a.id != "7"`, "/orders/x", map[string]string{"X-Item": "item-7"}},
		{"Variable proxy.pathsuffix", `<ExtractVariables name="EV"><VariablePrefix>a</VariablePrefix>
<Variable name="proxy.pathsuffix"><Pattern>/users/{id}</Pattern></Variable></ExtractVariables>`,
			`a.id != "42"`, "/orders/users/42", nil},
		{"Variable request header", `<ExtractVariables name="EV"><VariablePrefix>a</VariablePrefix>
<Variable name="request.header.authorization"><Pattern>Bearer {tok}</Pattern></Variable></ExtractVariables>`,
			`a.tok != "abc"`, "/orders/x", map[string]string{"Authorization": "Bearer abc"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			be := newTRNBackend(t, "be")
			frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/orders", Target: be.URL,
				PreFlow:  `<Request><Step><Name>EV</Name></Step><Step><Name>Deny</Name><Condition>` + c.cond + `</Condition></Step></Request>`,
				Policies: map[string]string{"EV": c.ev}}))
			if err != nil {
				t.Fatalf("transpile refused a request-sourced ExtractVariables: %v", err)
			}
			url := trnServe(t, frag)
			if code, body := trnDo(t, "GET", url+c.path, c.hdr); code != 200 {
				t.Errorf("extracted value didn't pass the check %q: %d %q", c.cond, code, body)
			}
			if code, _ := trnDo(t, "GET", url+"/orders/other", nil); code != 401 {
				t.Errorf("request without the value passed the check %q: %d", c.cond, code)
			}
		})
	}
}

func TestExtractVariables_UnreadableSourcesFailTranspile(t *testing.T) {
	cases := map[string]string{
		"Source response":          `<Source>response</Source><Header name="X-A"><Pattern>{v}</Pattern></Header>`,
		"Source callout":           `<Source>calloutResponse</Source><Header name="X-A"><Pattern>{v}</Pattern></Header>`,
		"Source clearPayload":      `<Source clearPayload="true">request</Source><Header name="X-A"><Pattern>{v}</Pattern></Header>`,
		"two Sources":              `<Source>request</Source><Source>request</Source><Header name="X-A"><Pattern>{v}</Pattern></Header>`,
		"URIPath":                  `<URIPath><Pattern>/users/{id}</Pattern></URIPath>`,
		"QueryParam":               `<QueryParam name="q"><Pattern>{v}</Pattern></QueryParam>`,
		"FormParam":                `<FormParam name="f"><Pattern>{v}</Pattern></FormParam>`,
		"JSONPayload":              `<JSONPayload><Variable name="v"><JSONPath>$.v</JSONPath></Variable></JSONPayload>`,
		"XMLPayload":               `<XMLPayload><Variable name="v"><XPath>/v</XPath></Variable></XMLPayload>`,
		"Variable response":        `<Variable name="response.content"><Pattern>{v}</Pattern></Variable>`,
		"Variable message":         `<Variable name="message.header.x"><Pattern>{v}</Pattern></Variable>`,
		"Variable request.content": `<Variable name="request.content"><Pattern>{v}</Pattern></Variable>`,
		"Variable unset built-in":  `<Variable name="client.host"><Pattern>{v}</Pattern></Variable>`,
		"Variable no name":         `<Variable><Pattern>{v}</Pattern></Variable>`,
		"two Patterns":             `<Header name="X-A"><Pattern>a-{v}</Pattern><Pattern>b-{v}</Pattern></Header>`,
		"duplicate Header":         `<Header name="X-A"><Pattern>{v}</Pattern></Header><Header name="x-a"><Pattern>{w}</Pattern></Header>`,
	}
	for name, inner := range cases {
		dir := trnWriteBundle(t, trnBundle{Base: "/orders", PreFlow: `<Request><Step><Name>EV</Name></Step></Request>`,
			Policies: map[string]string{"EV": `<ExtractVariables name="EV"><VariablePrefix>p</VariablePrefix>` + inner + `</ExtractVariables>`}})
		frag, err := trn2Transpile(t, dir)
		if err == nil {
			t.Errorf("%s: transpile succeeded although extract_vars can't read that source:\n%s", name, frag)
			continue
		}
		if !strings.Contains(err.Error(), "EV") {
			t.Errorf("%s: error doesn't name the policy: %v", name, err)
		}
	}
}

func TestExtractVariables_CalloutResponseVariableEmitted(t *testing.T) {
	dir := trnWriteBundle(t, trnBundle{Base: "/orders", PreFlow: `<Request><Step><Name>EV</Name></Step></Request>`,
		Policies: map[string]string{"EV": `<ExtractVariables name="EV"><VariablePrefix>auth</VariablePrefix>
<Variable name="calloutResponse.content"><Pattern>status={ok}</Pattern></Variable></ExtractVariables>`}})
	frag, err := trn2Transpile(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(frag, `variable_pattern calloutResponse.content "status={ok}"`) {
		t.Errorf("fragment doesn't read calloutResponse.content:\n%s", frag)
	}
	if strings.Contains(frag, "path_pattern") || strings.Contains(frag, "header_pattern") {
		t.Errorf("a <Variable> extraction reads the client's request:\n%s", frag)
	}
}
