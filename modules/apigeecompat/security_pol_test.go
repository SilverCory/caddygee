package apigeecompat

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"cloud.google.com/go/firestore"
	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
	"golang.org/x/oauth2"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"caddygee/internal/securitytest"
)

func polCtx() caddy.Context { return caddy.Context{Context: context.Background()} }

func polFS() *FlowState { return &FlowState{vars: map[string]interface{}{}} }

func polReq(method, target string, fs *FlowState) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	if fs != nil {
		r = r.WithContext(context.WithValue(r.Context(), flowStateKey, fs))
	}
	return r
}

type polNextRec struct{ ran atomic.Bool }

func (n *polNextRec) ServeHTTP(w http.ResponseWriter, r *http.Request) error {
	n.ran.Store(true)
	return nil
}

var polNoop = caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error { return nil })

func polParse(t testing.TB, src string, parse func(httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error)) (caddyhttp.MiddlewareHandler, error) {
	t.Helper()
	return parse(httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser(src)})
}

// polEmulator returns a Firestore client on the emulator, or skips.
func polEmulator(t *testing.T) *firestore.Client {
	t.Helper()
	if os.Getenv("FIRESTORE_EMULATOR_HOST") == "" {
		t.Skip("FIRESTORE_EMULATOR_HOST not set")
	}
	cl, err := firestore.NewClient(context.Background(), fmt.Sprintf("pol-%d", time.Now().UnixNano()))
	if err != nil {
		t.Fatalf("firestore client: %v", err)
	}
	t.Cleanup(func() { cl.Close() })
	return cl
}

// polDeadFirestore returns a client whose every call fails, without the emulator.
func polDeadFirestore(t *testing.T) *firestore.Client {
	t.Helper()
	t.Setenv("FIRESTORE_EMULATOR_HOST", "")
	cl, err := firestore.NewClient(context.Background(), "pol-dead",
		option.WithEndpoint("127.0.0.1:1"),
		option.WithoutAuthentication(),
		option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials())),
	)
	if err != nil {
		t.Fatalf("firestore client: %v", err)
	}
	t.Cleanup(func() { cl.Close() })
	return cl
}

// --- POL-01 -----------------------------------------------------------------

func TestSecurity_POL01_ConditionPathIsNormalised(t *testing.T) {
	for _, p := range []string{"//admin/users", "/./admin/users", "/x/../admin/users"} {
		r := polReq("GET", "/", polFS())
		r.URL.Path = p
		if !evalCondition(`proxy.pathsuffix MatchesPath "/admin/**"`, r, polFS()) {
			t.Errorf("path %q is not matched by MatchesPath \"/admin/**\"; a guard on /admin/** is skipped for a path the backend treats as /admin/users", p)
		}
	}
}

// --- POL-02 -----------------------------------------------------------------

func TestSecurity_POL02_CalloutAudienceBoundToTarget(t *testing.T) {
	var gotAuth atomic.Value
	gotAuth.Store("")
	attacker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
	}))
	defer attacker.Close()

	old := newIDTokenSource
	newIDTokenSource = func(ctx context.Context, aud string) (oauth2.TokenSource, error) {
		return oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "token-for-" + aud}), nil
	}
	defer func() { newIDTokenSource = old }()

	cases := []ServiceCallout{
		{TargetURL: "https://a.example.com/x", Audience: "https://b.example.com"},
		{TargetURL: "http://a.example.com/x", Audience: "http://a.example.com"},
	}
	for _, c := range cases {
		c := c
		if err := c.Provision(polCtx()); err == nil {
			t.Errorf("service_callout target_url %q with audience %q provisioned; the ID token must be bound to the destination and never sent over http", c.TargetURL, c.Audience)
		}
	}

	s := &ServiceCallout{TargetURL: attacker.URL + "/collect", Audience: "https://payments-internal.example.com"}
	if err := s.Provision(polCtx()); err != nil {
		return
	}
	_ = s.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", polFS()), polNoop)
	if a := gotAuth.Load().(string); a != "" {
		t.Errorf("gateway ID token for audience https://payments-internal.example.com was sent to %s: %q", attacker.URL, a)
	}
}

// --- POL-03 -----------------------------------------------------------------

func TestSecurity_POL03_KVMCollectionNotTenantSettable(t *testing.T) {
	_, err := polParse(t, "kvm {\n map_name secrets\n collection apps\n}", parseKVMCaddyfile)
	if err == nil {
		t.Error("kvm accepted `collection apps`: a fragment can read any Firestore collection with the gateway's credentials")
	}
}

func TestSecurity_POL03_KVMDocumentCannotOverwriteUnrelatedFlowVars(t *testing.T) {
	cl := polEmulator(t)
	ctx := context.Background()
	if _, err := cl.Collection("kvm").Doc("shared-config").Set(ctx, map[string]interface{}{
		"backendUrl":             "https://backend.example.com",
		"environment.name":       "attacker-env",
		"verifyapikey.VK.app_id": "forged-app",
	}); err != nil {
		t.Fatal(err)
	}
	k := &KVM{MapName: "shared-config", Collection: "kvm", fsClient: cl, logger: zap.NewNop(), kvCache: newTTLCache[map[string]string](time.Minute)}
	fs := polFS()
	fs.Set("environment.name", "prod")
	_ = k.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs), polNoop)
	if v := fs.GetString("environment.name"); v != "prod" {
		t.Errorf("KVM document overwrote environment.name with %q; only the keys the policy gets may be copied", v)
	}
	if v := fs.GetString("verifyapikey.VK.app_id"); v != "" {
		t.Errorf("KVM document set verifyapikey.VK.app_id=%q", v)
	}
}

// --- POL-04 -----------------------------------------------------------------

func TestSecurity_POL04_FlowvarValueNotExpandedAgain(t *testing.T) {
	fs := polFS()
	fs.Set("private.backend_secret", "s3cr3t")
	fs.Set("req.name", "{private.backend_secret}")

	a := AssignMessage{SetHeaders: map[string]string{"X-Name": "{flowvar.req.name}"}, Phase: "request"}
	r := polReq("GET", "/", fs)
	_ = a.ServeHTTP(httptest.NewRecorder(), r, polNoop)
	if got := r.Header.Get("X-Name"); got != "{private.backend_secret}" {
		t.Errorf("client value {private.backend_secret} was expanded to %q in a request header", got)
	}

	resp := AssignMessage{SetBody: `{"hello":"{flowvar.req.name}"}`, Phase: "response"}
	w := httptest.NewRecorder()
	_ = resp.ServeHTTP(w, polReq("GET", "/", fs), polNoop)
	if strings.Contains(w.Body.String(), "s3cr3t") {
		t.Errorf("response body leaked a flow variable to the client: %s", w.Body.String())
	}
}

func FuzzPOLAssignMessageNoPlaceholderExpansion(f *testing.F) {
	for _, s := range []string{"{secret.value}", "x{secret.value}y", "{flowvar.secret.value}", "{{secret.value}}", "plain", "{"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, client string) {
		if strings.Contains(client, "SECRETVALUE") {
			return
		}
		fs := polFS()
		fs.Set("secret.value", "SECRETVALUE")
		fs.Set("client.in", client)
		for _, tmpl := range []string{"{flowvar.client.in}", "a {client.in} b", "{client.in}{flowvar.client.in}"} {
			a := AssignMessage{SetBody: tmpl, Phase: "response"}
			w := httptest.NewRecorder()
			_ = a.ServeHTTP(w, polReq("GET", "/", fs), polNoop)
			if strings.Contains(w.Body.String(), "SECRETVALUE") {
				t.Fatalf("template %q with client value %q expanded a flow variable: %q", tmpl, client, w.Body.String())
			}
		}
	})
}

func TestSecurity_POL04_TemplatesStillExpand(t *testing.T) {
	fs := polFS()
	fs.Set("user.id", "42")
	fs.Set("user.name", "{user.id}")
	fs.Set("environment.name", "prod")

	a := AssignMessage{
		SetHeaders: map[string]string{
			"X-Both":    "{flowvar.user.id}-{environment.name}",
			"X-Literal": "{user.name}/{flowvar.user.name}",
			"X-Missing": "{flowvar.nope}{nope}",
		},
		AddHeaders: map[string]string{"X-Add": "id={user.id}"},
		Phase:      "request",
	}
	r := polReq("GET", "/", fs)
	_ = a.ServeHTTP(httptest.NewRecorder(), r, polNoop)
	for h, want := range map[string]string{
		"X-Both":    "42-prod",
		"X-Literal": "{user.id}/{user.id}",
		"X-Missing": "{flowvar.nope}{nope}",
		"X-Add":     "id=42",
	} {
		if got := r.Header.Get(h); got != want {
			t.Errorf("%s = %q, want %q", h, got, want)
		}
	}

	resp := AssignMessage{SetHeaders: map[string]string{"X-Out": "{flowvar.user.name}"}, SetBody: "{user.name}", Phase: "response"}
	w := httptest.NewRecorder()
	_ = resp.ServeHTTP(w, polReq("GET", "/", fs), polNoop)
	if got := w.Header().Get("X-Out"); got != "{user.id}" {
		t.Errorf("response header = %q, want literal {user.id}", got)
	}
	if got := w.Body.String(); got != "{user.id}" {
		t.Errorf("response body = %q, want literal {user.id}", got)
	}
}

// --- POL-05 -----------------------------------------------------------------

func TestSecurity_POL05_NonStringFlowVarsCompareAsStrings(t *testing.T) {
	fs := polFS()
	fs.Set("jwt.VJ.decoded.claim.email_verified", false)
	fs.Set("jwt.VJ.decoded.claim.tier", float64(3))
	r := polReq("GET", "/", fs)
	for _, c := range []string{
		`jwt.VJ.decoded.claim.email_verified = false`,
		`jwt.VJ.decoded.claim.email_verified = "false"`,
		`jwt.VJ.decoded.claim.tier = 3`,
		`jwt.VJ.decoded.claim.tier > 2`,
	} {
		if !evalCondition(c, r, fs) {
			t.Errorf("condition %q is false: non-string JWT claims read as empty, so the guarded step is skipped", c)
		}
	}

	j := &JavaScriptCallout{Source: `context.setVariable("blocked", true); context.setVariable("n", 5);`}
	if err := j.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	fs2 := polFS()
	r2 := polReq("GET", "/", fs2)
	if err := j.ServeHTTP(httptest.NewRecorder(), r2, polNoop); err != nil {
		t.Fatal(err)
	}
	for _, c := range []string{`blocked = true`, `blocked`, `n > 3`} {
		if !evalCondition(c, r2, fs2) {
			t.Errorf("condition %q is false after JavaScript set a boolean/number; a RaiseFault guarded by it fails open", c)
		}
	}

	q := &Quota{LimitRef: "lim", Interval: 60}
	if err := q.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	var codes []int
	for i := 0; i < 2; i++ {
		fs3 := polFS()
		fs3.Set("lim", int64(1))
		w := httptest.NewRecorder()
		_ = q.ServeHTTP(w, polReq("GET", "/", fs3), polNoop)
		codes = append(codes, w.Code)
	}
	if codes[1] != http.StatusTooManyRequests {
		t.Errorf("quota limit_ref set to the number 1 was ignored; second request got %d, want 429", codes[1])
	}
}

// --- POL-06 -----------------------------------------------------------------

func TestSecurity_POL06_ConditionsEvaluateLikeApigee(t *testing.T) {
	fs := polFS()
	fs.Set("role", "ADMIN")
	r := polReq("GET", "/orders?debug=true", fs)
	r.URL.Path = "/admin/users"
	cases := []struct {
		cond string
		want bool
	}{
		{`request.verb = "POST" || request.verb = "GET"`, true},
		{`request.verb = "GET" && request.header.x = "1"`, false},
		{`proxy.pathsuffix ~~ "/public.*"`, false},
		{`proxy.pathsuffix JavaRegex "/public.*"`, false},
		{`proxy.pathsuffix =| "/admin"`, true},
		{`request.verb == "GET" xyz garbage`, false},
		{`role = "admin"`, false},
		{`role := "admin"`, true},
		{`request.queryparam.debug = "true"`, true},
	}
	for _, c := range cases {
		if got := evalCondition(c.cond, r, fs); got != c.want {
			t.Errorf("condition %q evaluated to %v, Apigee gives %v", c.cond, got, c.want)
		}
	}
}

func TestSecurity_POL06_WhenKeepsQuotedValues(t *testing.T) {
	h, err := polParse(t, "when request.header.x-role = \"a b\" {\n raise_fault {\n status_code 403\n }\n}", parseConditionalCaddyfile)
	if err != nil {
		t.Fatal(err)
	}
	c := h.(*Conditional)
	r := polReq("GET", "/", polFS())
	r.Header.Set("X-Role", "a")
	if evalCondition(c.Condition, r, polFS()) {
		t.Errorf("condition parsed as %q matches header value \"a\"; the quoted literal \"a b\" was split", c.Condition)
	}
}

// FuzzPOLWhenPartialParseNeverTrue: appending a token that is never valid
// Apigee syntax must not leave the condition true.
func FuzzPOLWhenPartialParseNeverTrue(f *testing.F) {
	for _, s := range []string{`request.verb = "GET"`, `request.verb = "GET" && x = "1"`, `request.header.a != null`, `NOT (x = "1")`, `request.verb`, `(request.verb = "GET")`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, expr string) {
		r := polReq("GET", "/", polFS())
		r.Header.Set("A", "1")
		full := expr + " @@unparseable@@"
		if evalCondition(full, r, polFS()) {
			t.Fatalf("condition %q contains unparseable input but evaluated true", full)
		}
	})
}

// --- POL-07 -----------------------------------------------------------------

func TestSecurity_POL07_WhenKeepsInnerHandlerConfig(t *testing.T) {
	securitytest.Open(t, "POL-07")
	check := func(src string, wantKey string) {
		t.Helper()
		h, err := polParse(t, src, parseConditionalCaddyfile)
		if err != nil {
			return // rejecting is acceptable
		}
		inner := string(h.(*Conditional).Inner)
		if !strings.Contains(inner, wantKey) {
			t.Errorf("inner handler lost %q: %s", wantKey, inner)
		}
	}
	check("when request.header.origin != null {\n cors {\n allow_origins https://app.example.com\n allow_credentials true\n }\n}", "https://app.example.com")
	check("when a = b {\n kvm {\n map_name settings\n }\n}", "settings")
	check("when a = b {\n service_callout {\n target_url https://svc.example.com/x\n }\n}", "https://svc.example.com/x")

	h, err := polParse(t, "when a = b {\n raise_fault {\n status_code 403\n }\n assign_message {\n set_header X-A b\n }\n}", parseConditionalCaddyfile)
	if err == nil && !strings.Contains(string(h.(*Conditional).Inner), "raise_fault") {
		t.Errorf("two inner directives: the first was silently replaced by the second: %s", h.(*Conditional).Inner)
	}
}

// --- POL-08 -----------------------------------------------------------------

func polRunJS(t testing.TB, src string, timeoutMs int, hdr string) (time.Duration, bool) {
	t.Helper()
	j := &JavaScriptCallout{Source: src, TimeoutMs: timeoutMs}
	if err := j.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	r := polReq("GET", "/", polFS())
	if hdr != "" {
		r.Header.Set("X-In", hdr)
	}
	done := make(chan struct{})
	start := time.Now()
	go func() {
		_ = j.ServeHTTP(httptest.NewRecorder(), r, polNoop)
		close(done)
	}()
	select {
	case <-done:
		return time.Since(start), true
	case <-time.After(5 * time.Second):
		return time.Since(start), false
	}
}

func TestSecurity_POL08_JSTimeoutCoversNativeCalls(t *testing.T) {
	securitytest.Open(t, "POL-08")
	const timeoutMs = 20
	budget := 2*timeoutMs*time.Millisecond + 150*time.Millisecond
	for _, src := range []string{
		`/^(a+)+\1b$/.test("aaaaaaaaaaaaaaaaaaaaaaa")`,
		`var a = new Array(1<<20); a.fill(1); a.sort(function(x,y){return 0});`,
		`var s = "x".repeat(1<<26);`,
	} {
		took, ok := polRunJS(t, src, timeoutMs, "")
		if !ok || took > budget {
			t.Errorf("script %q with timeout_ms %d held the request for %v (budget %v)", src, timeoutMs, took, budget)
		}
	}
}

func TestSecurity_POL08_JSMemoryIsBounded(t *testing.T) {
	securitytest.Open(t, "POL-08")
	const limit = 64 << 20
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	polRunJS(t, `var s = "x".repeat(1<<28);`, 10000, "")
	runtime.ReadMemStats(&after)
	if d := after.TotalAlloc - before.TotalAlloc; d > limit {
		t.Errorf("one script allocated %d MB; no memory ceiling per request", d>>20)
	}
}

func TestSecurity_POL08_JSTimeoutIsCapped(t *testing.T) {
	securitytest.Open(t, "POL-08")
	j := &JavaScriptCallout{Source: `1`, TimeoutMs: 600000}
	if err := j.Provision(polCtx()); err == nil && j.TimeoutMs > 10000 {
		t.Errorf("timeout_ms 600000 accepted as %d ms; a tenant can hold gateway CPU for minutes per request", j.TimeoutMs)
	}
}

func FuzzPOLJavaScriptTimeBudget(f *testing.F) {
	for _, s := range []string{"aaaaaaaaaaaaaaaaaaaaaaa", "aab", "", "b"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		securitytest.Open(t, "POL-08")
		if len(in) > 64 {
			in = in[:64]
		}
		const timeoutMs = 20
		took, ok := polRunJS(t, `var v = context.requestHeaders["X-In"] || ""; /^(a+)+\1b$/.test(v);`, timeoutMs, in)
		if !ok || took > 2*timeoutMs*time.Millisecond+150*time.Millisecond {
			t.Fatalf("client header %q kept the script running %v with timeout_ms %d", in, took, timeoutMs)
		}
	})
}

// --- POL-09 -----------------------------------------------------------------

func TestSecurity_POL09_JSGlobalsDoNotLeakBetweenRequests(t *testing.T) {
	securitytest.Open(t, "POL-09")
	j := &JavaScriptCallout{Source: `if (context.getVariable("auth") !== null) { var tok = context.getVariable("auth"); }
context.setVariable("seen", String(tok));`}
	if err := j.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	fs1 := polFS()
	fs1.Set("auth", "alice-token")
	_ = j.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs1), polNoop)
	for i := 0; i < 4; i++ {
		fs2 := polFS()
		_ = j.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs2), polNoop)
		if s := fs2.GetString("seen"); s == "alice-token" {
			t.Fatalf("request without auth saw the previous request's token %q via a script global", s)
		}
	}
}

// --- POL-10 -----------------------------------------------------------------

func TestSecurity_POL10_QuotaAllowsExactlyTheLimit(t *testing.T) {
	q := &Quota{Allow: 3, Interval: 3600, Collection: "quotas", fsClient: polEmulator(t), logger: zap.NewNop()}
	for i := 1; i <= 5; i++ {
		next := &polNextRec{}
		w := httptest.NewRecorder()
		_ = q.ServeHTTP(w, polReq("GET", "/", polFS()), next)
		if want := i <= 3; next.ran.Load() != want {
			t.Errorf("request %d: passed=%v (status %d), want %v", i, next.ran.Load(), w.Code, want)
		}
	}
}

func TestSecurity_POL10_QuotaFailsClosedOnFirestoreError(t *testing.T) {
	q := &Quota{Allow: 100, Interval: 60, Collection: "quotas", fsClient: polDeadFirestore(t), logger: zap.NewNop()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	next := &polNextRec{}
	w := httptest.NewRecorder()
	_ = q.ServeHTTP(w, polReq("GET", "/", polFS()).WithContext(context.WithValue(ctx, flowStateKey, polFS())), next)
	if next.ran.Load() {
		t.Errorf("quota could not reach Firestore and passed the request through (status %d)", w.Code)
	}
}

func TestSecurity_POL10_QuotaHoldsUnderConcurrency(t *testing.T) {
	cl := polEmulator(t)
	q := &Quota{Allow: 10, Interval: 3600, Collection: "quotas", IdentifierRef: "id", fsClient: cl, logger: zap.NewNop()}
	var passed int64
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fs := polFS()
			fs.Set("id", "pol10-contended")
			next := &polNextRec{}
			_ = q.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs), next)
			if next.ran.Load() {
				atomic.AddInt64(&passed, 1)
			}
		}()
	}
	wg.Wait()
	if passed > 10 {
		t.Errorf("allow=10 but %d of 50 concurrent requests passed", passed)
	}
}

// --- POL-11 -----------------------------------------------------------------

func TestSecurity_POL11_QuotaCountersAreScoped(t *testing.T) {
	cl := polEmulator(t)
	a := &Quota{Allow: 1000, Interval: 3600, Collection: "quotas", fsClient: cl, logger: zap.NewNop()}
	b := &Quota{Allow: 5, Interval: 3600, Collection: "quotas", fsClient: cl, logger: zap.NewNop()}
	for i := 0; i < 5; i++ {
		_ = a.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", polFS()), polNoop)
	}
	w := httptest.NewRecorder()
	_ = b.ServeHTTP(w, polReq("GET", "/", polFS()), polNoop)
	if w.Code == http.StatusTooManyRequests {
		t.Error("another proxy's traffic exhausted this quota: counters are shared across policies")
	}

	c := &Quota{Allow: 1, Interval: 3600, Collection: "quotas", IdentifierRef: "id", fsClient: cl, logger: zap.NewNop()}
	for _, id := range []string{"client.x", "client/x"} {
		fs := polFS()
		fs.Set("id", id)
		w := httptest.NewRecorder()
		_ = c.ServeHTTP(w, polReq("GET", "/", fs), polNoop)
		if w.Code == http.StatusTooManyRequests {
			t.Errorf("identifier %q shares a counter with another identifier after sanitising", id)
		}
	}
}

// --- POL-12 -----------------------------------------------------------------

func TestSecurity_POL12_CalloutURLValuesAreEscaped(t *testing.T) {
	securitytest.Open(t, "POL-12")
	var got atomic.Value
	got.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got.Store(r.URL.RequestURI()) }))
	defer srv.Close()

	fs := polFS()
	ev := &ExtractVariables{Prefix: "p", PathPatterns: []string{"/users/{id}"}}
	r := polReq("GET", "/users/42%2F..%2F..%2Fadmin%3Fall=1", fs)
	_ = ev.ServeHTTP(httptest.NewRecorder(), r, polNoop)
	s := &ServiceCallout{TargetURL: srv.URL + "/v1/users/{flowvar.p.id}/profile"}
	if err := s.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	_ = s.ServeHTTP(httptest.NewRecorder(), r, polNoop)
	uri := got.Load().(string)
	if !strings.HasPrefix(uri, "/v1/users/") || !strings.HasSuffix(uri, "/profile") || strings.Contains(uri, "?") {
		t.Errorf("client value changed the callout URL structure: %q", uri)
	}
}

// --- POL-13 -----------------------------------------------------------------

func TestSecurity_POL13_CalloutBodyIsLimited(t *testing.T) {
	securitytest.Open(t, "POL-13")
	big := strings.Repeat("x", 10<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, big) }))
	defer srv.Close()
	s := &ServiceCallout{TargetURL: srv.URL}
	if err := s.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	fs := polFS()
	err := s.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs), polNoop)
	if err == nil && len(fs.GetString("calloutResponse.content")) >= 10<<20 {
		t.Error("service_callout read a 10 MiB response into memory with no limit")
	}
}

func TestSecurity_POL13_AssignMessageFixesContentLength(t *testing.T) {
	securitytest.Open(t, "POL-13")
	a := AssignMessage{SetBody: "a much longer replacement body", Phase: "response"}
	upstream := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		w.Header().Set("Content-Length", "5")
		w.WriteHeader(200)
		_, err := io.WriteString(w, "hello")
		return err
	})
	w := httptest.NewRecorder()
	_ = a.ServeHTTP(w, polReq("GET", "/", polFS()), upstream)
	if cl := w.Header().Get("Content-Length"); cl != "" && cl != fmt.Sprint(w.Body.Len()) {
		t.Errorf("Content-Length %s kept after set_body wrote %d bytes", cl, w.Body.Len())
	}
}

func TestSecurity_POL13_InMemoryQuotaEvictsExpiredBuckets(t *testing.T) {
	securitytest.Open(t, "POL-13")
	q := &Quota{Allow: 5, Interval: 1, IdentifierRef: "id"}
	if err := q.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 1000; i++ {
		fs := polFS()
		fs.Set("id", fmt.Sprintf("client-%d", i))
		_ = q.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs), polNoop)
	}
	time.Sleep(1100 * time.Millisecond)
	fs := polFS()
	fs.Set("id", "late")
	_ = q.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs), polNoop)
	q.mu.Lock()
	n := len(q.buckets)
	q.mu.Unlock()
	if n > 10 {
		t.Errorf("%d quota buckets kept after their windows expired; client-chosen identifiers grow memory without bound", n)
	}
}

// --- POL-14 -----------------------------------------------------------------

func TestSecurity_POL14_SpikeArrestSurvivesReload(t *testing.T) {
	securitytest.Open(t, "POL-14")
	sa1 := &SpikeArrest{Rate: "1pm"}
	if err := sa1.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	_ = sa1.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", polFS()), polNoop)
	sa2 := &SpikeArrest{Rate: "1pm"} // same policy after a config reload
	if err := sa2.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	_ = sa2.ServeHTTP(w, polReq("GET", "/", polFS()), polNoop)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("rate 1pm allowed a second request after a reload (status %d); any deploy resets every spike arrest", w.Code)
	}
}

// --- POL-15 -----------------------------------------------------------------

func polLegacyDebugToken(key []byte, id, sub string) string {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(id + "." + sub))
	return id + "." + base64.RawURLEncoding.EncodeToString([]byte(sub)) + "." + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

func polDebugEnabled(m FlowStateManager, r *http.Request) bool {
	var on bool
	_ = m.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		on = isDebug(r)
		return nil
	}))
	return on
}

func TestSecurity_POL15_DebugTokenWithoutExpiryRejected(t *testing.T) {
	securitytest.Open(t, "POL-15")
	key := []byte("0123456789abcdef0123456789abcdef")
	m := FlowStateManager{signingKey: key}
	r := polReq("GET", "/", nil)
	r.Header.Set("X-Apigee-Debug", polLegacyDebugToken(key, "AAAAAAAAAAAAA", "user-1"))
	if polDebugEnabled(m, r) {
		t.Error("a debug token with no expiry enabled debug mode; tokens must carry and enforce an expiry")
	}
}

func TestSecurity_POL15_DebugTokenNotAcceptedInQuery(t *testing.T) {
	securitytest.Open(t, "POL-15")
	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := IssueDebugToken(key, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	m := FlowStateManager{signingKey: key}
	if polDebugEnabled(m, polReq("GET", "/?_debug="+tok, nil)) {
		t.Error("debug token accepted from the query string, where it is logged and leaked via Referer")
	}
}

func TestSecurity_POL15_BlocklistFailsClosed(t *testing.T) {
	securitytest.Open(t, "POL-15")
	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := IssueDebugToken(key, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	m := FlowStateManager{signingKey: key, fsClient: polDeadFirestore(t), blocklistCache: newTTLCache[bool](time.Second)}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	r := polReq("GET", "/", nil).WithContext(ctx)
	r.Header.Set("X-Apigee-Debug", tok)
	if polDebugEnabled(m, r) {
		t.Error("blocklist lookup failed and the token was accepted anyway (fail open)")
	}
}

func TestSecurity_POL15_ShortSigningKeyRejected(t *testing.T) {
	securitytest.Open(t, "POL-15")
	t.Setenv("DEBUG_SIGNING_KEY", "short")
	var m FlowStateManager
	if err := m.Provision(polCtx()); err == nil && len(m.signingKey) > 0 {
		t.Error("a 5-byte DEBUG_SIGNING_KEY was accepted for HMAC debug tokens")
	}
}

// --- POL-16 -----------------------------------------------------------------

func TestSecurity_POL16_CORSHardening(t *testing.T) {
	securitytest.Open(t, "POL-16")
	c := CORS{AllowOrigins: []string{"https://app.example.com"}}
	r := polReq("GET", "/", nil)
	r.Header.Set("Origin", "https://app.example.com")
	w := httptest.NewRecorder()
	_ = c.ServeHTTP(w, r, polNoop)
	if !strings.Contains(strings.ToLower(strings.Join(w.Header().Values("Vary"), ",")), "origin") {
		t.Error("reflected Access-Control-Allow-Origin without Vary: Origin")
	}

	if err := (&CORS{}).Provision(polCtx()); err == nil {
		t.Error("cors with no allow_origins provisioned; it defaults to *")
	}
	if err := (&CORS{AllowOrigins: []string{"*"}, AllowCredentials: true}).Provision(polCtx()); err == nil {
		t.Error("cors with * and allow_credentials provisioned")
	}

	next := &polNextRec{}
	_ = c.ServeHTTP(httptest.NewRecorder(), polReq("OPTIONS", "/", nil), next)
	if !next.ran.Load() {
		t.Error("a non-CORS OPTIONS request (no Origin, no Access-Control-Request-Method) was answered by cors instead of the backend")
	}
}

func FuzzPOLCORSNoReflectionWithCredentials(f *testing.F) {
	f.Add("https://app.example.com", "https://app.example.com")
	f.Add("https://app.example.com", "https://APP.example.com")
	f.Add("https://app.example.com", "https://app.example.com.evil.net")
	f.Add("https://app.example.com", "null")
	f.Add("null", "null")
	f.Fuzz(func(t *testing.T, allowed, origin string) {
		if allowed == "" || allowed == "*" || strings.ContainsAny(allowed+origin, "\r\n\x00") {
			return
		}
		c := CORS{AllowOrigins: []string{allowed}, AllowCredentials: true}
		r := polReq("GET", "/", nil)
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		_ = c.ServeHTTP(w, r, polNoop)
		got := w.Header().Get("Access-Control-Allow-Origin")
		if got == "" {
			return
		}
		if got == "*" || !strings.EqualFold(got, allowed) {
			t.Fatalf("allow_origins [%q] with credentials reflected %q for Origin %q", allowed, got, origin)
		}
	})
}

// --- POL-17 -----------------------------------------------------------------

func TestSecurity_POL17_LibDirConfined(t *testing.T) {
	securitytest.Open(t, "POL-17")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lib.js"), []byte("var x = 1;"), 0o600); err != nil {
		t.Fatal(err)
	}
	j := &JavaScriptCallout{Source: "1", LibDir: dir}
	if err := j.Provision(polCtx()); err == nil {
		t.Errorf("lib_dir %q (absolute, outside any tenant root) was loaded", dir)
	}
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "lib.js"), []byte(`throw new Error("broken library")`), 0o600); err != nil {
		t.Fatal(err)
	}
	j2 := &JavaScriptCallout{Source: "1", LibDir: bad}
	if err := j2.Provision(polCtx()); err == nil {
		t.Error("a library that throws at load time was accepted silently")
	}
}

// --- extract_vars invariant (holds today; guards regressions) ---------------

func FuzzPOLExtractVarsProtectedNames(f *testing.F) {
	f.Add("Bearer abc", "/users/42")
	f.Add("Bearer {environment.name}", "/users/environment.name")
	f.Add("Bearer a}b{c", "/users/%2Fx")
	f.Add("", "/")
	f.Fuzz(func(t *testing.T, authz, path string) {
		protected := map[string]string{
			"environment.name":         "prod",
			"verifyapikey.VK.app_id":   "app-1",
			"jwt.VJ.decoded.claim.sub": "user-1",
		}
		fs := polFS()
		for k, v := range protected {
			fs.Set(k, v)
		}
		ev := &ExtractVariables{Prefix: "auth", HeaderPatterns: map[string]string{"Authorization": "Bearer {token}"}, PathPatterns: []string{"/users/{id}"}}
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.Path = "/" + strings.TrimPrefix(path, "/")
		r.Header["Authorization"] = []string{authz}
		r = r.WithContext(context.WithValue(r.Context(), flowStateKey, fs))
		_ = ev.ServeHTTP(httptest.NewRecorder(), r, polNoop)
		fs.mu.RLock()
		defer fs.mu.RUnlock()
		for k, v := range fs.vars {
			if want, ok := protected[k]; ok {
				if v != want {
					t.Fatalf("extract_vars overwrote protected %s with %v", k, v)
				}
				continue
			}
			if k != "auth.token" && k != "auth.id" {
				t.Fatalf("extract_vars wrote undeclared variable %q", k)
			}
		}
	})
}

// --- POL-18 (new) -----------------------------------------------------------

func TestSecurity_POL18_CalloutDoesNotFollowRedirects(t *testing.T) {
	securitytest.Open(t, "POL-18")
	var internalHit atomic.Bool
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		internalHit.Store(true)
		io.WriteString(w, `{"admin":"config"}`)
	}))
	defer internal.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, internal.URL+"/config/", http.StatusFound)
	}))
	defer redirector.Close()

	s := &ServiceCallout{TargetURL: redirector.URL + "/lookup"}
	if err := s.Provision(polCtx()); err != nil {
		t.Fatal(err)
	}
	fs := polFS()
	_ = s.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs), polNoop)
	if internalHit.Load() {
		t.Errorf("service_callout followed a redirect to another host; content now in flow state: %q", fs.GetString("calloutResponse.content"))
	}
}

// --- POL-19 (new) -----------------------------------------------------------

func TestSecurity_POL19_DebugTokenNotForwardedUpstream(t *testing.T) {
	securitytest.Open(t, "POL-19")
	key := []byte("0123456789abcdef0123456789abcdef")
	tok, err := IssueDebugToken(key, "user-1")
	if err != nil {
		t.Fatal(err)
	}
	m := FlowStateManager{signingKey: key}
	r := polReq("GET", "/orders?_debug="+tok, nil)
	r.Header.Set("X-Apigee-Debug", tok)
	var hdr, q string
	_ = m.ServeHTTP(httptest.NewRecorder(), r, caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
		hdr, q = r.Header.Get("X-Apigee-Debug"), r.URL.Query().Get("_debug")
		return nil
	}))
	if hdr != "" || q != "" {
		t.Errorf("debug token still on the request passed to later handlers and the backend (header %q, query %q)", hdr, q)
	}
}

// --- POL-20 (new) -----------------------------------------------------------

func TestSecurity_POL20_MatchesPathIsLinear(t *testing.T) {
	path := strings.Repeat("/a", 8000)
	r := polReq("GET", "/", polFS())
	r.URL.Path = path
	start := time.Now()
	evalCondition(`proxy.pathsuffix MatchesPath "/**/a/**/x"`, r, polFS())
	if d := time.Since(start); d > 50*time.Millisecond {
		t.Errorf("MatchesPath with two ** took %v on a 16 KB client path; cost grows polynomially with path length", d)
	}
}
