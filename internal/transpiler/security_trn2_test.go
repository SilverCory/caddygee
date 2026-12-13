package transpiler_test

import (
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"
	"unicode/utf8"

	"caddygee/internal/apigee"
	"caddygee/internal/securitytest"
	"caddygee/internal/transpiler"
)

// trn2WriteFile writes one extra file into a bundle written by trnWriteBundle.
func trn2WriteFile(t *testing.T, dir, rel, body string) {
	t.Helper()
	full := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// trn2ServeDir transpiles dir and serves it wrapped in a handle block for
// prefixes, as the deploy server's ownership wrapping does. ok is false when
// the transpiler refused the bundle, which is an acceptable fix.
func trn2ServeDir(t *testing.T, dir string, prefixes ...string) (string, bool) {
	t.Helper()
	frag, err := trnFragment(t, dir)
	if err != nil {
		t.Logf("transpile refused the bundle (acceptable): %v", err)
		return "", false
	}
	var paths []string
	for _, p := range prefixes {
		paths = append(paths, p, p+"/*")
	}
	wrapped := "\t@trn2_owner path " + strings.Join(paths, " ") + "\n\thandle @trn2_owner {\n" + frag + "\n\t\trespond 404\n\t}"
	return trnServe(t, wrapped), true
}

// trn2DoMulti sends GET url with header name repeated once per value.
func trn2DoMulti(t *testing.T, url, name string, values ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for _, v := range values {
		req.Header.Add(name, v)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func trn2Transpile(t *testing.T, dir string, skip ...string) (string, error) {
	t.Helper()
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		return "", err
	}
	return transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true, SkipPolicies: skip})
}

// ---------------------------------------------------------------------------
// TRN-16: condition literals are rewritten by the transpiler
// ---------------------------------------------------------------------------

func TestSecurity_TRN16_RegexEscapesKeptInFlowConditions(t *testing.T) {
	securitytest.Open(t, "TRN-16")
	t.Run("digit class", func(t *testing.T) {
		be := newTRNBackend(t, "be")
		url, ok := trnServeBundle(t, trnBundle{Base: "/orders", Target: be.URL,
			Flows: `<Flow name="user"><Condition>proxy.pathsuffix ~~ "/users/\d+"</Condition>` + trnDenyStep + `</Flow>` +
				`<Flow name="rest"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition></Flow>`})
		if !ok {
			return
		}
		if code, body := trnDo(t, "GET", url+"/orders/users/42", nil); code != 401 {
			t.Errorf(`flow on JavaRegex "/users/\d+" (with an auth step) didn't match /users/42: got %d %q; \d became the letter d, so the request skipped the flow's auth`, code, body)
		}
	})
	t.Run("escaped dot", func(t *testing.T) {
		be := newTRNBackend(t, "be")
		url, ok := trnServeBundle(t, trnBundle{Base: "/orders", Target: be.URL,
			Flows: `<Flow name="css"><Condition>proxy.pathsuffix ~~ "/public/[a-z]+\.css"</Condition></Flow>` +
				`<Flow name="rest"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition>` + trnDenyStep + `</Flow>`})
		if !ok {
			return
		}
		if code, body := trnDo(t, "GET", url+"/orders/public/ab_css", nil); code != 401 {
			t.Errorf(`/public/ab_css matched the unauthenticated flow "/public/[a-z]+\.css": got %d %q; \. became any character`, code, body)
		}
	})
	t.Run("whitespace in a step literal", func(t *testing.T) {
		be := newTRNBackend(t, "be")
		url, ok := trnServeBundle(t, trnBundle{Base: "/orders", Target: be.URL,
			PreFlow: `<Request><Step><Name>Deny</Name><Condition>request.header.x-mode = "a  b"</Condition></Step></Request>`})
		if !ok {
			return
		}
		if code, body := trnDo(t, "GET", url+"/orders/x", map[string]string{"X-Mode": "a  b"}); code != 401 {
			t.Errorf(`step condition request.header.x-mode = "a  b" didn't match "a  b": got %d %q; the transpiler collapsed whitespace inside the string literal`, code, body)
		}
	})
}

// ---------------------------------------------------------------------------
// TRN-17: MatchesPath ** differs between flow matchers and the when evaluator
// ---------------------------------------------------------------------------

func TestSecurity_TRN17_MatchesPathFlowAgreesWithStep(t *testing.T) {
	securitytest.Open(t, "TRN-17")
	globs := []string{"/admin/**", "/a/**/b", "/**/export"}
	var flows, steps string
	for i, g := range globs {
		cond := `proxy.pathsuffix MatchesPath "` + g + `"`
		flows += `<Flow name="f` + strconv.Itoa(i) + `"><Condition>` + cond + `</Condition>` + trnDenyStep + `</Flow>`
		steps += `<Step><Name>Deny</Name><Condition>` + cond + `</Condition></Step>`
	}
	flows += `<Flow name="rest"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition></Flow>`
	be := newTRNBackend(t, "be")
	flowFrag, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/orders", Target: be.URL, Flows: flows}))
	if err != nil {
		t.Logf("transpile refused the bundle (acceptable): %v", err)
		return
	}
	stepFrag, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/steps", Target: be.URL, PreFlow: `<Request>` + steps + `</Request>`}))
	if err != nil {
		t.Fatal(err)
	}
	url := trnServe(t, flowFrag, stepFrag)
	for _, p := range []string{"/admin", "/a/b", "/export", "/admin/x", "/a/x/b", "/x/export"} {
		flowCode, _ := trnDo(t, "GET", url+"/orders"+p, nil)
		stepCode, _ := trnDo(t, "GET", url+"/steps"+p, nil)
		if (flowCode == 401) != (stepCode == 401) {
			t.Errorf("suffix %s: the MatchesPath flow answered %d but the same condition as a step answered %d; flow matchers and the when evaluator disagree on **, so a flow's auth steps are skipped for a path the condition covers", p, flowCode, stepCode)
		}
	}
}

// ---------------------------------------------------------------------------
// TRN-18: nested base paths in one bundle are routed in file-name order
// ---------------------------------------------------------------------------

func TestSecurity_TRN18_NestedBasePathRoutesToMostSpecificEndpoint(t *testing.T) {
	securitytest.Open(t, "TRN-18")
	be := newTRNBackend(t, "be")
	dir := trnWriteBundle(t, trnBundle{Base: "/orders", Target: be.URL})
	// "zz-admin.xml" sorts after "default.xml", so its endpoint is emitted second.
	trn2WriteFile(t, dir, "proxies/zz-admin.xml", `<ProxyEndpoint name="admin">
<HTTPProxyConnection><BasePath>/orders/admin</BasePath></HTTPProxyConnection>
<PreFlow>`+trnDenyStep+`</PreFlow>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`)
	url, ok := trn2ServeDir(t, dir, "/orders")
	if !ok {
		return
	}
	for _, p := range []string{"/orders/admin", "/orders/admin/users"} {
		if code, body := trnDo(t, "GET", url+p, nil); code != 401 {
			t.Errorf("GET %s reached the /orders endpoint instead of the /orders/admin endpoint and its auth step: %d %q", p, code, body)
		}
	}
}

// ---------------------------------------------------------------------------
// TRN-19: ExtractVariables reads the client request whatever its Source
// ---------------------------------------------------------------------------

func TestSecurity_TRN19_ExtractVariablesDoesNotReadClientForOtherSources(t *testing.T) {
	securitytest.Open(t, "TRN-19")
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

// ---------------------------------------------------------------------------
// TRN-20: Quota time units other than minute, hour and day become seconds
// ---------------------------------------------------------------------------

var trn2IntervalLine = regexp.MustCompile(`(?m)^\s*interval\s+(\d+)\s*$`)

func TestSecurity_TRN20_QuotaTimeUnitNotTreatedAsSeconds(t *testing.T) {
	securitytest.Open(t, "TRN-20")
	cases := []struct {
		unit string
		min  int
	}{
		{"week", 7 * 86400},
		{"month", 28 * 86400},
		{"Month", 28 * 86400},
	}
	for _, c := range cases {
		dir := trnWriteBundle(t, trnBundle{Base: "/orders", PreFlow: `<Request><Step><Name>Q</Name></Step></Request>`,
			Policies: map[string]string{"Q": `<Quota name="Q"><Allow count="1000"/><Interval>1</Interval><TimeUnit>` + c.unit + `</TimeUnit></Quota>`}})
		frag, err := trn2Transpile(t, dir)
		if err != nil {
			continue // refusing the unit is an acceptable fix
		}
		m := trn2IntervalLine.FindStringSubmatch(frag)
		if m == nil {
			t.Fatalf("no quota interval in:\n%s", frag)
		}
		if n, _ := strconv.Atoi(m[1]); n < c.min {
			t.Errorf("Quota of 1000 per 1 %s was emitted with interval %d seconds: the limit applies per %d s instead of per %s", c.unit, n, n, c.unit)
		}
	}
	dir := trnWriteBundle(t, trnBundle{Base: "/orders", PreFlow: `<Request><Step><Name>Q</Name></Step></Request>`,
		Policies: map[string]string{"Q": `<Quota name="Q"><Allow count="100000" countRef="verifyapikey.VK.apiproduct.developer.quota.limit"/><Interval>1</Interval><TimeUnit>day</TimeUnit></Quota>`}})
	if frag, err := trn2Transpile(t, dir); err == nil && !strings.Contains(frag, "limit_ref") {
		t.Errorf("Quota <Allow countRef> was dropped and the fallback count used for every caller:\n%s", frag)
	}
}

// ---------------------------------------------------------------------------
// TRN-21: policy content the gateway doesn't model is dropped silently
// ---------------------------------------------------------------------------

func TestSecurity_TRN21_AssignVariableGuardNotDropped(t *testing.T) {
	securitytest.Open(t, "TRN-21")
	be := newTRNBackend(t, "be")
	url, ok := trnServeBundle(t, trnBundle{Base: "/orders", Target: be.URL,
		PreFlow: `<Request><Step><Name>Flag</Name><Condition>request.header.x-internal-token != "s3cret"</Condition></Step>` +
			`<Step><Name>Deny</Name><Condition>blocked = "true"</Condition></Step></Request>`,
		Policies: map[string]string{"Flag": `<AssignMessage name="Flag"><AssignVariable><Name>blocked</Name><Value>true</Value></AssignVariable></AssignMessage>`}})
	if !ok {
		return
	}
	if code, body := trnDo(t, "GET", url+"/orders/x", nil); code != 401 {
		t.Errorf("AssignVariable that sets the flag guarding a RaiseFault was dropped, so the request passed: %d %q", code, body)
	}
}

func TestSecurity_TRN21_UnmodelledPolicyContentFailsTranspile(t *testing.T) {
	securitytest.Open(t, "TRN-21")
	policies := map[string]string{
		"AssignMessage createNew":  `<AssignMessage name="P"><AssignTo createNew="true" type="request">calloutRequest</AssignTo><Set><Headers><Header name="Authorization">Basic c2VjcmV0</Header></Headers></Set></AssignMessage>`,
		"AssignMessage Set Verb":   `<AssignMessage name="P"><Set><Verb>GET</Verb></Set></AssignMessage>`,
		"AssignMessage QueryParam": `<AssignMessage name="P"><Remove><QueryParams><QueryParam name="apikey"/></QueryParams></Remove></AssignMessage>`,
		"AssignMessage Copy":       `<AssignMessage name="P"><Copy source="request"><Headers><Header name="X-A"/></Headers></Copy></AssignMessage>`,
		"SpikeArrest Identifier":   `<SpikeArrest name="P"><Identifier ref="client.ip"/><Rate>10ps</Rate></SpikeArrest>`,
		"RaiseFault Headers":       `<RaiseFault name="P"><FaultResponse><Set><Headers><Header name="WWW-Authenticate">Bearer</Header></Headers><StatusCode>401</StatusCode></Set></FaultResponse></RaiseFault>`,
		"ExtractVariables URIPath": `<ExtractVariables name="P"><URIPath><Pattern>/users/{id}</Pattern></URIPath></ExtractVariables>`,
	}
	for name, xml := range policies {
		dir := trnWriteBundle(t, trnBundle{Base: "/orders", PreFlow: `<Request><Step><Name>P</Name></Step></Request>`,
			Policies: map[string]string{"P": xml}})
		if frag, err := trn2Transpile(t, dir); err == nil {
			t.Errorf("%s: transpile succeeded although the gateway can't run that part of the policy:\n%s", name, frag)
		}
	}

	dir := trnWriteBundle(t, trnBundle{Base: "/orders"})
	trn2WriteFile(t, dir, "proxies/default.xml", `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
<FaultRules><FaultRule name="scrub"><Step><Name>Deny</Name></Step><Condition>response.status.code >= 500</Condition></FaultRule></FaultRules>
<DefaultFaultRule name="all"><AlwaysEnforce>true</AlwaysEnforce><Step><Name>Deny</Name></Step></DefaultFaultRule>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`)
	if frag, err := trn2Transpile(t, dir); err == nil {
		t.Errorf("FaultRules and DefaultFaultRule steps were dropped without an error:\n%s", frag)
	}
}

// ---------------------------------------------------------------------------
// TRN-22: request methods in another case skip method-scoped flows
// ---------------------------------------------------------------------------

func TestSecurity_TRN22_LowercaseMethodCannotSkipMethodFlow(t *testing.T) {
	securitytest.Open(t, "TRN-22")
	be := newTRNBackend(t, "be")
	url, ok := trnServeBundle(t, trnBundle{Base: "/orders", Target: be.URL,
		Flows: `<Flow name="del"><Condition>request.verb = "DELETE"</Condition>` + trnDenyStep + `</Flow>` +
			`<Flow name="rest"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition></Flow>`})
	if !ok {
		return
	}
	for _, m := range []string{"delete", "Delete"} {
		before := be.count()
		code, body := trnDo(t, m, url+"/orders/items/1", nil)
		if be.count() != before {
			t.Errorf("method %q skipped the DELETE flow's auth step and reached the upstream: %d %q", m, code, body)
		}
	}
}

// ---------------------------------------------------------------------------
// TRN-23: a ProxyEndpoint with no RouteRule is sent to a target
// ---------------------------------------------------------------------------

func TestSecurity_TRN23_EndpointWithoutRouteRuleCallsNoTarget(t *testing.T) {
	securitytest.Open(t, "TRN-23")
	be := newTRNBackend(t, "be")
	dir := trnWriteBundle(t, trnBundle{Base: "/orders", Target: be.URL, PreFlow: trnDenyStep})
	trn2WriteFile(t, dir, "proxies/status.xml", `<ProxyEndpoint name="status">
<HTTPProxyConnection><BasePath>/orders-status</BasePath></HTTPProxyConnection>
</ProxyEndpoint>`)
	url, ok := trn2ServeDir(t, dir, "/orders", "/orders-status")
	if !ok {
		return
	}
	before := be.count()
	code, body := trnDo(t, "GET", url+"/orders-status/admin/export", nil)
	if be.count() != before {
		t.Errorf("an endpoint with no RouteRule proxied to the bundle's target, skipping the /orders endpoint's auth: %d %q", code, body)
	}
}

// ---------------------------------------------------------------------------
// TRN-24: --skip-policy accepts some security policy types
// ---------------------------------------------------------------------------

func TestSecurity_TRN24_SkipPolicyRefusesSecurityTypes(t *testing.T) {
	securitytest.Open(t, "TRN-24")
	types := map[string]string{
		"Script":                  `<Script name="P"><ResourceURL>py://check.py</ResourceURL></Script>`,
		"Ldap":                    `<Ldap name="P"><LdapResource>dir</LdapResource></Ldap>`,
		"ExternalCallout":         `<ExternalCallout name="P"><GrpcConnection><Server name="authz"/></GrpcConnection></ExternalCallout>`,
		"GraphQL":                 `<GraphQL name="P"><Action>parse</Action><MaxDepth>5</MaxDepth></GraphQL>`,
		"AssertCondition":         `<AssertCondition name="P"><Condition>request.header.x = "1"</Condition></AssertCondition>`,
		"MonetizationLimitsCheck": `<MonetizationLimitsCheck name="P"/>`,
	}
	for typ, xml := range types {
		dir := trnWriteBundle(t, trnBundle{Base: "/orders", PreFlow: `<Request><Step><Name>P</Name></Step></Request>`,
			Policies: map[string]string{"P": xml}})
		if _, err := trn2Transpile(t, dir, "P"); err == nil {
			t.Errorf("--skip-policy dropped a %s policy, which can deny requests", typ)
		}
	}
}

// ---------------------------------------------------------------------------
// TRN-25: Apigee header variable suffixes read as header names
// ---------------------------------------------------------------------------

func TestSecurity_TRN25_HeaderValuesCountNotReadAsHeaderName(t *testing.T) {
	securitytest.Open(t, "TRN-25")
	be := newTRNBackend(t, "be")
	url, ok := trnServeBundle(t, trnBundle{Base: "/orders", Target: be.URL,
		PreFlow: `<Request><Step><Name>Deny</Name><Condition>request.header.X-Tenant.values.count > 1</Condition></Step></Request>`})
	if !ok {
		return
	}
	before := be.count()
	code, body := trn2DoMulti(t, url+"/orders/x", "X-Tenant", "a", "b")
	if be.count() != before {
		t.Errorf("request.header.X-Tenant.values.count > 1 was false for two X-Tenant headers (read as a header named X-Tenant.values.count): %d %q", code, body)
	}
}

// ---------------------------------------------------------------------------
// TRN-26: a flow whose RouteRules select nothing falls into later flows
// ---------------------------------------------------------------------------

func TestSecurity_TRN26_UnroutedFlowDoesNotFallIntoLaterFlow(t *testing.T) {
	securitytest.Open(t, "TRN-26")
	be := newTRNBackend(t, "be")
	dir := trnWriteBundle(t, trnBundle{Base: "/orders", Target: be.URL,
		Policies: map[string]string{"TagB": trn07Tag("TagB", "X-Routed", "1", false)}})
	trn2WriteFile(t, dir, "proxies/default.xml", `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
<Flows>
<Flow name="admin"><Condition>proxy.pathsuffix MatchesPath "/admin/**"</Condition></Flow>
<Flow name="reads"><Condition>request.verb = "GET"</Condition><Request><Step><Name>TagB</Name></Step></Request></Flow>
</Flows>
<RouteRule name="r"><Condition>request.header.x-routed = "1"</Condition><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`)
	url, ok := trn2ServeDir(t, dir, "/orders")
	if !ok {
		return
	}
	before := be.count()
	code, body := trnDo(t, "GET", url+"/orders/admin/x", nil)
	if be.count() != before {
		t.Errorf("a request the admin flow handled, with no RouteRule matching, ran the reads flow's steps and was routed by them: %d %q", code, body)
	}
}

// ---------------------------------------------------------------------------
// Fuzz targets
// ---------------------------------------------------------------------------

// FuzzTRN2StepConditionReachesWhenUnchanged holds that a step condition with
// no whitespace in its literal reaches the when handler byte for byte, so no
// bundle value is rewritten or reinterpreted between the bundle and the
// runtime evaluator.
func FuzzTRN2StepConditionReachesWhenUnchanged(f *testing.F) {
	for _, s := range []string{"plain", `a\"b`, "a`b", `\d+`, "{x}", "a}b{", `\`, "#x", "é", "{$HOME}"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		if !utf8.ValidString(v) || strings.ContainsRune(v, utf8.RuneError) {
			return
		}
		for _, r := range v {
			if unicode.IsSpace(r) || r < 0x20 || r == 0x7f {
				return
			}
		}
		cond := `request.header.x = "` + v + `"`
		frag, err := trn2Transpile(t, trnWriteBundle(t, trnBundle{Base: "/orders",
			PreFlow: `<Request><Step><Name>Deny</Name><Condition>` + xmlEscape(cond) + `</Condition></Step></Request>`}))
		if err != nil {
			return // refusing a value is fail-closed
		}
		cfg, err := trnAdapt(frag)
		if err != nil {
			return
		}
		var got []string
		trnWalk(trn2JSON(t, cfg), func(k string, val any, _ bool) {
			if k == "condition" {
				s, _ := val.(string)
				got = append(got, s)
			}
		}, false)
		if len(got) != 1 || got[0] != cond {
			t.Fatalf("step condition %q reached the when handler as %q", cond, got)
		}
	})
}

// FuzzTRN2QuotaIntervalCoversTimeUnit holds that a Quota's emitted interval
// is never shorter than the Interval and TimeUnit the policy names (TRN-20).
func FuzzTRN2QuotaIntervalCoversTimeUnit(f *testing.F) {
	f.Add(uint8(0), uint16(1))
	f.Add(uint8(4), uint16(1))
	f.Add(uint8(5), uint16(3))
	f.Fuzz(func(t *testing.T, u uint8, n uint16) {
		securitytest.Open(t, "TRN-20")
		units := []string{"second", "minute", "hour", "day", "week", "month", "MONTH", "Week"}
		secs := []int{1, 60, 3600, 86400, 7 * 86400, 28 * 86400, 28 * 86400, 7 * 86400}
		i := int(u) % len(units)
		interval := int(n)%1000 + 1
		frag, err := trn2Transpile(t, trnWriteBundle(t, trnBundle{Base: "/orders", PreFlow: `<Request><Step><Name>Q</Name></Step></Request>`,
			Policies: map[string]string{"Q": `<Quota name="Q"><Allow count="10"/><Interval>` + strconv.Itoa(interval) + `</Interval><TimeUnit>` + units[i] + `</TimeUnit></Quota>`}}))
		if err != nil {
			return
		}
		m := trn2IntervalLine.FindStringSubmatch(frag)
		if m == nil {
			t.Fatalf("no interval emitted:\n%s", frag)
		}
		if got, _ := strconv.Atoi(m[1]); got < interval*secs[i] {
			t.Fatalf("Quota per %d %s emitted interval %d s, shorter than %d s", interval, units[i], got, interval*secs[i])
		}
	})
}

func trn2JSON(t *testing.T, b []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}
