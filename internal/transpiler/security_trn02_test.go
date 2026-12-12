package transpiler_test

import (
	"strings"
	"testing"

	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
)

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
