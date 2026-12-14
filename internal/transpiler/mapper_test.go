package transpiler_test

import (
	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
	_ "caddygee/modules/apigeecompat"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func trnFindRoute(routes []*transpiler.Route, name string) *transpiler.Route {
	for _, r := range routes {
		if r.MatcherName == name {
			return r
		}
		for _, h := range r.Handlers {
			// SubrouteHandler only exists once KNOWN-01 is fixed; reach it by reflection.
			if f := reflect.ValueOf(h).FieldByName("Routes"); f.IsValid() {
				if found := trnFindRoute(f.Interface().([]*transpiler.Route), name); found != nil {
					return found
				}
			}
		}
	}
	return nil
}

func TestSecurity_TRN03_UntranslatableFlowConditionRefused(t *testing.T) {
	conds := []string{
		`proxy.pathsuffix JavaRegex "^/public/.*"`,
		`proxy.pathsuffix ~~ "^/public/.*"`,
		`request.verb = "GET" &amp;&amp; proxy.pathsuffix MatchesPath "/public/**"`,
		`request.queryparam.debug = "true"`,
		`NOT (request.verb = "POST")`,
		`(request.verb = "POST") or (request.verb = "DELETE")`,
		`request.verb = "GET" and request.queryparam.admin = "1"`,
		`request.path MatchesPath "/orders/admin/**"`,
		`request.header.x-role != "admin"`,
	}
	for _, c := range conds {
		dir := trnWriteBundle(t, trnBundle{
			Base:  "/orders",
			Flows: `<Flow name="flowundertest"><Condition>` + c + `</Condition></Flow>`,
		})
		bundle, err := apigee.ParseBundle(dir)
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := transpiler.Transpile(bundle, transpiler.Options{})
		if err != nil {
			continue // refusing is the fix
		}
		var routes []*transpiler.Route
		for _, s := range cfg.Servers {
			routes = append(routes, s.Routes...)
		}
		r := trnFindRoute(routes, "orders_flowundertest")
		if r == nil {
			t.Errorf("%s: flow route not found", c)
			continue
		}
		if r.Matcher == nil {
			t.Errorf("%s: flow emitted with no matcher, so it matches every request", c)
			continue
		}
		if len(r.Matcher.Unsupported) > 0 {
			t.Errorf("%s: transpile succeeded although part of the condition was dropped: %v", c, r.Matcher.Unsupported)
		}
	}
}

func TestSecurity_TRN03_DroppedORBranchDoesNotBypassFlow(t *testing.T) {
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:   "/orders",
		Target: be.URL,
		Flows: `<Flow name="write"><Condition>(request.verb = "POST") or (request.verb = "DELETE")</Condition>` + trnDenyStep + `</Flow>
<Flow name="read"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition></Flow>`,
	})
	if !ok {
		return
	}
	if code, body := trnDo(t, "DELETE", url+"/orders/x", nil); code != http.StatusUnauthorized {
		t.Errorf("DELETE /orders/x skipped the write flow's auth step: %d %s", code, body)
	}
}

func TestSecurity_TRN04_DoubleStarFlowCoversDeepPaths(t *testing.T) {
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:     "/orders",
		Target:   be.URL,
		Flows:    `<Flow name="admin"><Condition>proxy.pathsuffix MatchesPath "/admin/**"</Condition>` + trnDenyStep + `</Flow>`,
		PostFlow: `<Request><Step><Name>Tag</Name></Step></Request>`,
		Policies: map[string]string{"Tag": `<AssignMessage name="Tag"><Set><Headers><Header name="X-Post">1</Header></Headers></Set></AssignMessage>`},
	})
	if !ok {
		return
	}
	for _, p := range []string{"/orders/admin/x", "/orders/admin/x/y", "/orders/admin/users/42/delete"} {
		if code, body := trnDo(t, "GET", url+p, nil); code != http.StatusUnauthorized {
			t.Errorf("GET %s bypassed the /admin/** flow: %d %s", p, code, body)
		}
	}
}

func TestSecurity_TRN04_SingleStarFlowDoesNotCoverDeepPaths(t *testing.T) {
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:   "/orders",
		Target: be.URL,
		Flows: `<Flow name="item"><Condition>proxy.pathsuffix MatchesPath "/items/*"</Condition></Flow>
<Flow name="rest"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition>` + trnDenyStep + `</Flow>`,
	})
	if !ok {
		return
	}
	if code, body := trnDo(t, "GET", url+"/orders/items/1/secret", nil); code != http.StatusUnauthorized {
		t.Errorf("GET /orders/items/1/secret was taken by the single-segment /items/* flow: %d %s", code, body)
	}
}

func TestSecurity_TRN05_NotPathExclusionHonoursBasePath(t *testing.T) {
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:   "/orders",
		Target: be.URL,
		Flows: `<Flow name="public"><Condition>NOT (proxy.pathsuffix MatchesPath "/admin/**")</Condition></Flow>
<Flow name="admin"><Condition>proxy.pathsuffix MatchesPath "/admin/**"</Condition>` + trnDenyStep + `</Flow>`,
	})
	if !ok {
		return
	}
	if code, body := trnDo(t, "GET", url+"/orders/admin/x", nil); code != http.StatusUnauthorized {
		t.Errorf("GET /orders/admin/x matched the public flow despite NOT /admin/**: %d %s", code, body)
	}
}

func TestSecurity_TRN05_PositiveAndNegatedMethodsNotMerged(t *testing.T) {
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:   "/orders",
		Target: be.URL,
		Flows: `<Flow name="w"><Condition>request.verb = "POST" and NOT (request.verb ~~ "^(OPTIONS)$")</Condition>` + trnDenyStep + `</Flow>
<Flow name="rest"><Condition>proxy.pathsuffix MatchesPath "/**"</Condition></Flow>`,
	})
	if !ok {
		return
	}
	if code, body := trnDo(t, "POST", url+"/orders/x", nil); code != http.StatusUnauthorized {
		t.Errorf("POST /orders/x skipped the POST-only flow: %d %s", code, body)
	}
	if code, body := trnDo(t, "GET", url+"/orders/x", nil); code == http.StatusUnauthorized {
		t.Errorf("GET /orders/x was caught by the POST-only flow: %d %s", code, body)
	}
}

func TestSecurity_TRN05_JSONKeepsNegatedMethodsWithExcludedPaths(t *testing.T) {
	dir := trnWriteBundle(t, trnBundle{
		Base:  "/orders",
		Flows: `<Flow name="ro"><Condition>NOT (request.verb ~~ "^(POST|DELETE)$") and NOT (proxy.pathsuffix MatchesPath "/admin/**")</Condition></Flow>`,
	})
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		t.Fatal(err)
	}
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "json"})
	if err != nil {
		return
	}
	var root any
	_ = json.Unmarshal([]byte(out), &root)
	negMethod, negPath := false, false
	trnWalk(root, func(k string, v any, inNot bool) {
		if inNot && k == "method" {
			negMethod = true
		}
		if inNot && k == "path" {
			if arr, ok := v.([]any); ok {
				for _, p := range arr {
					if s, _ := p.(string); strings.HasPrefix(s, "/orders/") {
						negPath = true
					}
				}
			}
		}
		// MatchesPath globs translate to path_regexp, anchored on the base path.
		if inNot && k == "path_regexp" {
			if m, ok := v.(map[string]any); ok {
				if s, _ := m["pattern"].(string); strings.HasPrefix(s, "^(?i:/orders)/") {
					negPath = true
				}
			}
		}
	}, false)
	if !negMethod {
		t.Errorf("JSON output dropped the negated method matcher (POST|DELETE)")
	}
	if !negPath {
		t.Errorf("JSON output's negated path is not under the base path /orders")
	}
}

func TestSecurity_TRN07_PostFlowRunsOnFlowMatchedRequests(t *testing.T) {
	be := newTRNBackend(t, "orders")
	url, ok := trnServeBundle(t, trnBundle{
		Base:     "/orders",
		Target:   be.URL,
		Flows:    `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
		PostFlow: `<Request><Step><Name>Tag</Name></Step></Request>`,
		Policies: map[string]string{"Tag": `<AssignMessage name="Tag"><Set><Headers><Header name="X-Post">ran</Header></Headers></Set></AssignMessage>`},
	})
	if !ok {
		return
	}
	if _, body := trnDo(t, "GET", url+"/orders/x", nil); !strings.Contains(body, `x-post="ran"`) {
		t.Errorf("PostFlow request step did not run on a request a flow handled: backend saw %s", body)
	}
}

func TestSecurity_TRN07_StepsOutsideProxyRequestFlowsNotDropped(t *testing.T) {
	key := `<VerifyAPIKey name="Key"><APIKey ref="request.header.x-api-key"/></VerifyAPIKey>`
	strip := `<AssignMessage name="Strip"><AssignTo type="response"/><Remove><Headers><Header name="X-Internal-Secret"/></Headers></Remove></AssignMessage>`
	cases := map[string]trnBundle{
		"TargetEndpoint PreFlow":          {TargetXML: `<PreFlow><Request><Step><Name>Key</Name></Step></Request></PreFlow>`},
		"TargetEndpoint Flow":             {TargetXML: `<Flows><Flow name="t"><Request><Step><Name>Key</Name></Step></Request></Flow></Flows>`},
		"ProxyEndpoint PreFlow Response":  {PreFlow: `<Response><Step><Name>Strip</Name></Step></Response>`},
		"ProxyEndpoint PostFlow Response": {PostFlow: `<Response><Step><Name>Strip</Name></Step></Response>`},
	}
	for name, b := range cases {
		b.Base = "/orders"
		b.Flows = `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`
		b.Policies = map[string]string{"Key": key, "Strip": strip}
		frag, err := trnFragment(t, trnWriteBundle(t, b))
		if err != nil {
			continue // refusing is acceptable
		}
		want := "verify_api_key"
		if strings.Contains(name, "Response") {
			want = "remove_header X-Internal-Secret"
		}
		if !strings.Contains(frag, want) {
			t.Errorf("%s: step silently dropped (no %q in fragment):\n%s", name, want, frag)
		}
	}
}

func TestSecurity_TRN07_AssignToResponseKeepsResponsePhase(t *testing.T) {
	frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{
		Base:     "/orders",
		Flows:    `<Flow name="get"><Condition>request.verb = "GET"</Condition><Request><Step><Name>Strip</Name></Step></Request></Flow>`,
		Policies: map[string]string{"Strip": `<AssignMessage name="Strip"><AssignTo type="response"/><Remove><Headers><Header name="X-Internal-Secret"/></Headers></Remove></AssignMessage>`},
	}))
	if err != nil {
		return
	}
	if !strings.Contains(frag, "phase response") {
		t.Errorf("AssignMessage with AssignTo type=\"response\" was emitted for the request phase:\n%s", frag)
	}
}

func TestSecurity_TRN08_UnmatchedRequestDoesNotReachOtherTenant(t *testing.T) {
	victim := newTRNBackend(t, "victim")
	other := newTRNBackend(t, "other")
	vf, err := trnFragment(t, trnWriteBundle(t, trnBundle{
		Base: "/payments", Target: victim.URL,
		Flows: `<Flow name="list"><Condition>request.verb = "GET"</Condition></Flow>`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	of, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/", Target: other.URL}))
	if err != nil {
		t.Logf("transpile refused a / base path (acceptable): %v", err)
		of = ""
	}
	url := trnServe(t, vf, of)
	code, body := trnDo(t, "POST", url+"/payments/charge", map[string]string{"X-Api-Key": "victim-key"})
	if other.count() > 0 {
		t.Errorf("POST /payments/charge (no victim flow matched) reached another tenant's backend: %d %s", code, body)
	}
}

func trnKnown01Bundles(t *testing.T, orders, payments string) (*apigee.Bundle, *apigee.Bundle) {
	o, err := apigee.ParseBundle(trnWriteBundle(t, trnBundle{
		Base: "/orders", Target: orders,
		PreFlow: trnDenyStep,
		Flows:   `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	p, err := apigee.ParseBundle(trnWriteBundle(t, trnBundle{
		Base: "/payments", Target: payments,
		Flows: `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
	}))
	if err != nil {
		t.Fatal(err)
	}
	return o, p
}

func trnKnown01Check(t *testing.T, url string, orders, payments *trnBackend) {
	t.Helper()
	if code, body := trnDo(t, "GET", url+"/orders/x", nil); code != http.StatusUnauthorized || orders.count() > 0 {
		t.Errorf("PreFlow auth step did not run before the flow: GET /orders/x -> %d %s", code, body)
	}
	if code, body := trnDo(t, "GET", url+"/payments/x", nil); code != http.StatusOK || payments.count() == 0 {
		t.Errorf("/orders PreFlow applied to another proxy: GET /payments/x -> %d %s", code, body)
	}
}

func TestSecurity_KNOWN01_PreFlowRunsAndIsScopedCaddyfile(t *testing.T) {
	orders, payments := newTRNBackend(t, "orders"), newTRNBackend(t, "payments")
	o, p := trnKnown01Bundles(t, orders.URL, payments.URL)
	var frags []string
	for _, b := range []*apigee.Bundle{o, p} {
		f, err := transpiler.Emit(b, transpiler.Options{Format: "caddyfile", Fragment: true})
		if err != nil {
			t.Fatal(err)
		}
		frags = append(frags, f)
	}
	trnKnown01Check(t, trnServe(t, frags...), orders, payments)
}

func TestSecurity_KNOWN01_PreFlowRunsAndIsScopedJSON(t *testing.T) {
	t.Run("flows run after PreFlow", func(t *testing.T) {
		orders := newTRNBackend(t, "orders")
		url := trnServeJSON(t, trnBundle{
			Base: "/orders", Target: orders.URL,
			PreFlow:  `<Request><Step><Name>Tag</Name></Step></Request>`,
			Flows:    `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
			Policies: map[string]string{"Tag": `<AssignMessage name="Tag"><Set><Headers><Header name="X-Post">pre</Header></Headers></Set></AssignMessage>`},
		})
		if code, body := trnDo(t, "GET", url+"/orders/x", nil); !strings.Contains(body, `x-post="pre"`) {
			t.Errorf("JSON emitter: request did not go through PreFlow then the flow to the target: GET /orders/x -> %d %q", code, body)
		}
	})
	t.Run("PreFlow scoped to base path", func(t *testing.T) {
		orders := newTRNBackend(t, "orders")
		url := trnServeJSON(t, trnBundle{
			Base: "/orders", Target: orders.URL,
			PreFlow: trnDenyStep,
			Flows:   `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`,
		})
		if code, body := trnDo(t, "GET", url+"/payments/x", nil); code == http.StatusUnauthorized {
			t.Errorf("JSON emitter: /orders PreFlow ran on another path: GET /payments/x -> %d %s", code, body)
		}
	})
}

func TestSecurity_TRN13_BasePathWildcardsAndPlaceholdersRejected(t *testing.T) {
	for _, base := range []string{"/orders*", "*", "/*", "/{http.request.header.x-route}", "/orders/{path.0}"} {
		frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: base, Flows: `<Flow name="get"><Condition>request.verb = "GET"</Condition></Flow>`}))
		if err != nil {
			continue
		}
		cfg, err := trnAdapt(frag)
		if err != nil {
			continue
		}
		for _, p := range trnShapeOf(t, cfg).paths {
			literal := strings.TrimSuffix(p, "/*")
			if strings.ContainsAny(literal, "*{}") {
				t.Errorf("BasePath %q was emitted as path matcher %q, which Caddy expands as a wildcard or placeholder", base, p)
			}
		}
	}
}

func TestSecurity_TRN13_PlaceholderBasePathCannotCaptureOtherTenant(t *testing.T) {
	victim := newTRNBackend(t, "victim")
	attacker := newTRNBackend(t, "attacker")
	af, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/{http.request.header.x-route}", Target: attacker.URL}))
	if err != nil {
		t.Logf("transpile refused the placeholder base path (acceptable): %v", err)
		return
	}
	vf, err := trnFragment(t, trnWriteBundle(t, trnBundle{Base: "/payments", Target: victim.URL}))
	if err != nil {
		t.Fatal(err)
	}
	url := trnServe(t, af, vf) // merge order follows fragment names
	code, body := trnDo(t, "GET", url+"/payments/x", map[string]string{"X-Route": "payments", "X-Api-Key": "victim-key"})
	if attacker.count() > 0 {
		t.Errorf("a client header steered GET /payments/x to the tenant with base path {http.request.header.x-route}: %d %s", code, body)
	}
}

// TestSecurity_TRN03_FlowConditionsMatchLikeApigee serves a flow guarded by
// Deny under each condition, in both output formats, and checks that exactly
// the requests the condition accepts reach Deny.
func TestSecurity_TRN03_FlowConditionsMatchLikeApigee(t *testing.T) {
	type req struct {
		method, path, role string
	}
	reqs := []req{
		{"GET", "/orders/a", ""}, {"POST", "/orders/a", ""}, {"DELETE", "/orders/a/b", "admin"},
		{"GET", "/orders/admin/x", ""}, {"GET", "/orders/admin/x/y", "user"}, {"GET", "/orders/ADMIN/x", ""},
		{"GET", "/ORDERS/admin/x", ""}, {"GET", "/orders/items/1", ""}, {"GET", "/orders/items/1/secret", ""},
		{"GET", "/orders/public/x?debug=true", ""}, {"OPTIONS", "/orders/health", ""}, {"GET", "/orders/health", "admin"},
		{"GET", "/orders//admin/x", ""}, {"GET", "/orders/x/../admin/x", ""},
	}
	pathOf := func(r req) string {
		p, _, _ := strings.Cut(r.path, "?")
		p = strings.Replace(p, "//", "/", -1)
		p = strings.Replace(p, "/x/../", "/", -1)
		return strings.TrimPrefix(strings.TrimPrefix(p, "/orders"), "/ORDERS")
	}
	cases := []struct {
		cond string
		ref  func(r req) bool
	}{
		{`proxy.pathsuffix MatchesPath "/admin/**"`, func(r req) bool { return strings.HasPrefix(pathOf(r), "/admin/") }},
		{`proxy.pathsuffix MatchesPath "/items/*"`, func(r req) bool {
			s := pathOf(r)
			return strings.HasPrefix(s, "/items/") && !strings.Contains(s[len("/items/"):], "/")
		}},
		{`(request.verb = "POST") or (request.verb = "DELETE")`, func(r req) bool { return r.method == "POST" || r.method == "DELETE" }},
		{`NOT (request.verb = "GET")`, func(r req) bool { return r.method != "GET" }},
		{`request.verb = "GET" &amp;&amp; proxy.pathsuffix JavaRegex "/admin/.*"`, func(r req) bool {
			return r.method == "GET" && strings.HasPrefix(pathOf(r), "/admin/")
		}},
		{`request.verb = "OPTIONS" || request.header.x-role = "admin"`, func(r req) bool { return r.method == "OPTIONS" || r.role == "admin" }},
		{`request.queryparam.debug = "true"`, func(r req) bool { return strings.HasSuffix(r.path, "?debug=true") }},
		{`request.path MatchesPath "/orders/a/**"`, func(r req) bool { return strings.HasPrefix(r.path, "/orders/a/") }},
		{`NOT (proxy.pathsuffix MatchesPath "/admin/**") and NOT (request.verb ~~ "^(POST|DELETE)$")`, func(r req) bool {
			return !strings.HasPrefix(pathOf(r), "/admin/") && r.method != "POST" && r.method != "DELETE"
		}},
		{`proxy.pathsuffix MatchesPath "/admin/**" and proxy.pathsuffix MatchesPath "/**/y"`, func(r req) bool {
			s := pathOf(r)
			return strings.HasPrefix(s, "/admin/") && strings.HasSuffix(s, "/y")
		}},
	}
	for _, c := range cases {
		b := trnBundle{
			Base:     "/orders",
			Flows:    `<Flow name="f"><Condition>` + c.cond + `</Condition>` + trnDenyStep + `</Flow>`,
			PostFlow: `<Request><Step><Name>Tag</Name></Step></Request>`,
			Policies: map[string]string{"Tag": `<AssignMessage name="Tag"><Set><Headers><Header name="X-Post">1</Header></Headers></Set></AssignMessage>`},
		}
		for _, format := range []string{"caddyfile", "json"} {
			t.Run(format+" "+c.cond, func(t *testing.T) {
				be := newTRNBackend(t, "orders")
				b.Target = be.URL
				var url string
				if format == "json" {
					url = trnServeJSON(t, b)
				} else {
					frag, err := trnFragment(t, trnWriteBundle(t, b))
					if err != nil {
						t.Fatalf("transpile: %v", err)
					}
					url = trnServe(t, frag)
				}
				for _, r := range reqs {
					hdr := map[string]string{}
					if r.role != "" {
						hdr["X-Role"] = r.role
					}
					code, body := trnDo(t, r.method, url+r.path, hdr)
					if got, want := code == http.StatusUnauthorized, c.ref(r); got != want {
						t.Errorf("%s %s (x-role=%q): flow matched=%v, want %v (%d %s)", r.method, r.path, r.role, got, want, code, body)
					}
				}
			})
		}
	}
}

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

func TestSecurity_TRN16_RegexEscapesKeptInFlowConditions(t *testing.T) {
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

func trn2JSON(t *testing.T, b []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// Every verify_api_key the transpiler emits must carry the proxy's base path,
// whatever handler it is nested in (Flow subroutes, PostFlow, conditions).
func TestSecurity_AUTH02_EveryVerifyAPIKeyGetsBasePath(t *testing.T) {
	b, err := apigee.ParseBundle(testdataPath("security", "AUTH", "flow_key", "apiproxy"))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	out, err := transpiler.Emit(b, transpiler.Options{Format: "caddyfile", Fragment: true})
	if err != nil {
		t.Fatalf("Emit: %v", err)
	}
	blocks := strings.Split(out, "verify_api_key {")[1:]
	if len(blocks) < 2 {
		t.Fatalf("expected verify_api_key in the Flow and the PostFlow, got %d:\n%s", len(blocks), out)
	}
	for i, blk := range blocks {
		body := blk[:strings.Index(blk, "}")]
		if !strings.Contains(body, "base_path /auth-orders") {
			t.Errorf("verify_api_key #%d has no base_path /auth-orders, so it matches products against the stripped request path and a key for any other proxy is accepted (K-2):\nverify_api_key {%s}", i+1, body)
		}
	}
}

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

func TestTranspile_BasePathMatchesBareAndSubpaths(t *testing.T) {
	bundle := &apigee.Bundle{
		ProxyEndpoints: []apigee.ProxyEndpoint{
			{
				Name:                "default",
				HTTPProxyConnection: apigee.HTTPProxyConnection{BasePath: "/orders-api"},
				Flows: []apigee.Flow{
					{Name: "Default"},
				},
			},
		},
	}
	cfg, err := transpiler.Transpile(bundle, transpiler.Options{ListenAddress: ":2015"})
	if err != nil {
		t.Fatalf("Transpile: %v", err)
	}
	srv := cfg.Servers["srv0"]
	if srv == nil || len(srv.Routes) == 0 {
		t.Fatal("expected srv0 with routes")
	}
	route := srv.Routes[0]
	if route.Matcher == nil {
		t.Fatal("expected a matcher on the base-path flow")
	}
	want := map[string]bool{"/orders-api": false, "/orders-api/*": false}
	for _, p := range route.Matcher.Paths {
		if _, ok := want[p]; ok {
			want[p] = true
		}
	}
	for p, found := range want {
		if !found {
			t.Errorf("matcher paths %v missing %q", route.Matcher.Paths, p)
		}
	}
}
