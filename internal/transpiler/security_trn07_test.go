package transpiler_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
)

// trn07Tag returns an AssignMessage that appends value to header in the
// request phase, or in the response phase when resp is set.
func trn07Tag(name, header, value string, resp bool) string {
	to := ""
	if resp {
		to = `<AssignTo type="response"/>`
	}
	return `<AssignMessage name="` + name + `">` + to + `<Add><Headers><Header name="` + header + `">` + value + `</Header></Headers></Add></AssignMessage>`
}

func trn07Step(name string) string { return `<Step><Name>` + name + `</Name></Step>` }

// trn07Backend echoes the X-Order request header values, comma-joined, in
// its body and in an X-Seen response header.
func trn07Backend(t *testing.T, name string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen := strings.Join(r.Header.Values("X-Order"), ",")
		w.Header().Set("X-Seen", seen)
		w.Header().Set("X-Internal-Secret", "s3cr3t")
		_, _ = w.Write([]byte(name + ":" + seen))
	}))
	t.Cleanup(s.Close)
	return s
}

func trn07Get(t *testing.T, url string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp, b.String()
}

// trn07FullBundle has a request and a response step in every section of the
// ProxyEndpoint and the TargetEndpoint.
func trn07FullBundle(target string) trnBundle {
	pol := map[string]string{}
	for _, n := range []string{"PPre", "PFlow", "PPost", "TPre", "TFlow", "TPost"} {
		pol[n+"Req"] = trn07Tag(n+"Req", "X-Order", n, false)
		pol[n+"Resp"] = trn07Tag(n+"Resp", "X-Resp", n, true)
	}
	pol["Strip"] = `<AssignMessage name="Strip"><AssignTo type="response"/><Remove><Headers><Header name="X-Internal-Secret"/></Headers></Remove></AssignMessage>`
	return trnBundle{
		Base:     "/orders",
		Target:   target,
		PreFlow:  `<Request>` + trn07Step("PPreReq") + `</Request><Response>` + trn07Step("PPreResp") + `</Response>`,
		Flows:    `<Flow name="get"><Condition>request.verb = "GET"</Condition><Request>` + trn07Step("PFlowReq") + `</Request><Response>` + trn07Step("PFlowResp") + `</Response></Flow>`,
		PostFlow: `<Request>` + trn07Step("PPostReq") + `</Request><Response>` + trn07Step("PPostResp") + trn07Step("Strip") + `</Response>`,
		TargetXML: `<PreFlow><Request>` + trn07Step("TPreReq") + `</Request><Response>` + trn07Step("TPreResp") + `</Response></PreFlow>` +
			`<Flows><Flow name="tflow"><Condition>request.header.x-tflow = "yes"</Condition><Request>` + trn07Step("TFlowReq") + `</Request><Response>` + trn07Step("TFlowResp") + `</Response></Flow></Flows>` +
			`<PostFlow><Request>` + trn07Step("TPostReq") + `</Request><Response>` + trn07Step("TPostResp") + `</Response></PostFlow>`,
		Policies: pol,
	}
}

func trn07CheckOrder(t *testing.T, url string) {
	t.Helper()
	cases := []struct {
		name     string
		hdr      map[string]string
		wantReq  string
		wantResp string
	}{
		{"target flow matched", map[string]string{"X-Tflow": "yes"},
			"PPre,PFlow,PPost,TPre,TFlow,TPost", "TPre,TFlow,TPost,PPre,PFlow,PPost"},
		{"no target flow", nil,
			"PPre,PFlow,PPost,TPre,TPost", "TPre,TPost,PPre,PFlow,PPost"},
	}
	for _, c := range cases {
		resp, body := trn07Get(t, url+"/orders/x", c.hdr)
		if want := "orders:" + c.wantReq; body != want {
			t.Errorf("%s: request steps ran as %q, want %q", c.name, body, want)
		}
		if got := strings.Join(resp.Header.Values("X-Resp"), ","); got != c.wantResp {
			t.Errorf("%s: response steps ran as %q, want %q", c.name, got, c.wantResp)
		}
		if got := resp.Header.Get("X-Internal-Secret"); got != "" {
			t.Errorf("%s: PostFlow response step didn't remove X-Internal-Secret (%q)", c.name, got)
		}
	}
}

func TestSecurity_TRN07_StepsRunInApigeeOrder(t *testing.T) {
	be := trn07Backend(t, "orders")
	frag, err := trnFragment(t, trnWriteBundle(t, trn07FullBundle(be.URL)))
	if err != nil {
		t.Fatal(err)
	}
	trn07CheckOrder(t, trnServe(t, frag))
}

func TestSecurity_TRN07_StepsRunInApigeeOrderJSON(t *testing.T) {
	be := trn07Backend(t, "orders")
	trn07CheckOrder(t, trnServeJSON(t, trn07FullBundle(be.URL)))
}

func TestSecurity_TRN07_FallbackRunsPostFlowAndTargetSteps(t *testing.T) {
	be := trn07Backend(t, "orders")
	b := trn07FullBundle(be.URL)
	url := trnServe(t, mustTRNFragment(t, b))
	_, body := trn07Get(t, url+"/orders/x", nil)
	if body != "orders:PPre,PFlow,PPost,TPre,TPost" {
		t.Fatalf("GET: %q", body)
	}
	// POST matches no proxy flow, so it takes the PostFlow fallback.
	req, _ := http.NewRequest("POST", url+"/orders/x", nil)
	r2, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	r2.Body.Close()
	if got := r2.Header.Get("X-Seen"); got != "PPre,PPost,TPre,TPost" {
		t.Errorf("fallback request steps ran as %q", got)
	}
	if got := strings.Join(r2.Header.Values("X-Resp"), ","); got != "TPre,TPost,PPre,PPost" {
		t.Errorf("fallback response steps ran as %q", got)
	}
}

func mustTRNFragment(t *testing.T, b trnBundle) string {
	t.Helper()
	frag, err := trnFragment(t, trnWriteBundle(t, b))
	if err != nil {
		t.Fatal(err)
	}
	return frag
}

// trn07WriteFiles writes an apiproxy directory from relative paths to XML.
func trn07WriteFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "apiproxy")
	for p, body := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSecurity_TRN07_ConditionalTargetsRunOnlyTheirOwnSteps(t *testing.T) {
	a := trn07Backend(t, "a")
	b := trn07Backend(t, "b")
	dir := trn07WriteFiles(t, map[string]string{
		"proxies/default.xml": `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
<Flows><Flow name="get"><Condition>request.verb = "GET"</Condition></Flow></Flows>
<RouteRule name="a"><Condition>request.header.x-env = "a"</Condition><TargetEndpoint>a</TargetEndpoint></RouteRule>
<RouteRule name="b"><TargetEndpoint>b</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
		"targets/a.xml":     `<TargetEndpoint name="a"><PreFlow><Request>` + trn07Step("TagA") + `</Request></PreFlow><HTTPTargetConnection><URL>` + a.URL + `</URL></HTTPTargetConnection></TargetEndpoint>`,
		"targets/b.xml":     `<TargetEndpoint name="b"><PreFlow><Request>` + trn07Step("TagB") + `</Request></PreFlow><HTTPTargetConnection><URL>` + b.URL + `</URL></HTTPTargetConnection></TargetEndpoint>`,
		"policies/TagA.xml": trn07Tag("TagA", "X-Order", "A", false),
		"policies/TagB.xml": trn07Tag("TagB", "X-Order", "B", false),
	})
	frag, err := trnFragment(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	url := trnServe(t, frag)
	if _, body := trn07Get(t, url+"/orders/x", map[string]string{"X-Env": "a"}); body != "a:A" {
		t.Errorf("x-env=a: got %q, want a:A", body)
	}
	if _, body := trn07Get(t, url+"/orders/x", nil); body != "b:B" {
		t.Errorf("default: got %q, want b:B", body)
	}
}

func TestSecurity_TRN07_InexpressibleStepsFailTranspile(t *testing.T) {
	deny := trnDeny
	cases := map[string]struct {
		b    trnBundle
		want string
	}{
		"RaiseFault in a PostFlow response": {
			trnBundle{PostFlow: `<Response>` + trn07Step("Deny") + `</Response>`}, `"Deny"`},
		"RaiseFault in a TargetEndpoint flow response": {
			trnBundle{TargetXML: `<Flows><Flow name="t"><Response>` + trn07Step("Deny") + `</Response></Flow></Flows>`}, `"Deny"`},
		"AssignTo response in a request flow": {
			trnBundle{PreFlow: `<Request>` + trn07Step("Out") + `</Request>`}, `"Out"`},
		"AssignTo request in a response flow": {
			trnBundle{PreFlow: `<Response>` + trn07Step("In") + `</Response>`}, `"In"`},
		"response step condition reads the response": {
			trnBundle{PostFlow: `<Response><Step><Name>Out</Name><Condition>response.status.code = 500</Condition></Step></Response>`}, `"Out"`},
		"unparseable target flow condition": {
			trnBundle{TargetXML: `<Flows><Flow name="t"><Condition>request.verb ==== "GET"</Condition></Flow></Flows>`}, `flow "t"`},
	}
	for name, c := range cases {
		c.b.Base = "/orders"
		c.b.Flows = `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`
		c.b.Policies = map[string]string{
			"Deny": deny,
			"Out":  trn07Tag("Out", "X-A", "1", true),
			"In":   `<AssignMessage name="In"><AssignTo type="request"/><Set><Headers><Header name="X-A">1</Header></Headers></Set></AssignMessage>`,
		}
		_, err := trnFragment(t, trnWriteBundle(t, c.b))
		if err == nil {
			t.Errorf("%s: transpiled; want an error", name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q doesn't name %s", name, err, c.want)
		}
	}
}

func TestSecurity_TRN07_RouteRuleToUnusableTargetFails(t *testing.T) {
	for name, target := range map[string]string{
		"missing target":     "",
		"target with no URL": `<TargetEndpoint name="other"><HTTPTargetConnection><LoadBalancer><Server name="s"/></LoadBalancer></HTTPTargetConnection></TargetEndpoint>`,
	} {
		files := map[string]string{
			"proxies/default.xml": `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
<RouteRule name="other"><Condition>request.header.x-env = "a"</Condition><TargetEndpoint>other</TargetEndpoint></RouteRule>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
			"targets/default.xml": `<TargetEndpoint name="default"><HTTPTargetConnection><URL>http://127.0.0.1:9</URL></HTTPTargetConnection></TargetEndpoint>`,
		}
		if target != "" {
			files["targets/other.xml"] = target
		}
		bundle, err := apigee.ParseBundle(trn07WriteFiles(t, files))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true}); err == nil {
			t.Errorf("%s: transpiled; requests for that rule would go to the next rule's target", name)
		}
	}
}

func TestSecurity_TRN07_TargetVerifyAPIKeyGetsBasePath(t *testing.T) {
	dir := trn07WriteFiles(t, map[string]string{
		"proxies/default.xml": `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>/orders</BasePath></HTTPProxyConnection>
<RouteRule name="a"><Condition>request.header.x-env = "a"</Condition><TargetEndpoint>a</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
		"targets/a.xml":    `<TargetEndpoint name="a"><Flows><Flow name="f"><Condition>request.verb = "GET"</Condition><Request>` + trn07Step("Key") + `</Request></Flow></Flows><HTTPTargetConnection><URL>http://127.0.0.1:9</URL></HTTPTargetConnection></TargetEndpoint>`,
		"policies/Key.xml": `<VerifyAPIKey name="Key"><APIKey ref="request.header.x-api-key"/></VerifyAPIKey>`,
	})
	frag, err := trnFragment(t, dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := trnAdapt(frag)
	if err != nil {
		t.Fatalf("adapt: %v\n%s", err, frag)
	}
	var root any
	if err := json.Unmarshal(cfg, &root); err != nil {
		t.Fatal(err)
	}
	var found bool
	trn07Walk(root, func(m map[string]any) {
		if m["handler"] == "verify_api_key" {
			found = true
			if m["base_path"] != "/orders" {
				t.Errorf("verify_api_key inside a target flow has base_path %v, want /orders", m["base_path"])
			}
		}
	})
	if !found {
		t.Fatalf("no verify_api_key in the adapted config:\n%s", frag)
	}
}

func trn07Walk(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		fn(x)
		for _, c := range x {
			trn07Walk(c, fn)
		}
	case []any:
		for _, c := range x {
			trn07Walk(c, fn)
		}
	}
}
