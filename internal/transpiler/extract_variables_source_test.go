package transpiler_test

import (
	"strings"
	"testing"
)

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
