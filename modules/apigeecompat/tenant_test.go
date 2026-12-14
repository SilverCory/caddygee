package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"go.uber.org/zap"
)

// tenantReq is polReq for a route owned by project.
func tenantReq(project string, fs *FlowState) *http.Request {
	r := polReq("GET", "/", fs)
	ctx := context.WithValue(r.Context(), caddyhttp.VarsCtxKey, map[string]any{TenantVar: project})
	return r.WithContext(ctx)
}

func TestKVMReadsOnlyItsProjectsMap(t *testing.T) {
	cl := polEmulator(t)
	ctx := context.Background()
	for project, val := range map[string]string{"proj-a": "a-value", "proj-b": "b-value"} {
		if _, err := cl.Collection("kvm").Doc(kvmDocID(project, "config")).Set(ctx, map[string]any{"backendUrl": val}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := cl.Collection("kvm").Doc("config").Set(ctx, map[string]any{"backendUrl": "unscoped"}); err != nil {
		t.Fatal(err)
	}
	k := &KVM{MapName: "config", Collection: "kvm", fsClient: cl, logger: zap.NewNop(), kvCache: newTTLCache[map[string]string](time.Minute)}
	for project, want := range map[string]string{"proj-a": "a-value", "proj-b": "b-value"} {
		fs := polFS()
		_ = k.ServeHTTP(httptest.NewRecorder(), tenantReq(project, fs), polNoop)
		if got := fs.GetString("backendUrl"); got != want {
			t.Errorf("project %s read backendUrl=%q, want %q", project, got, want)
		}
	}
	fs := polFS()
	_ = k.ServeHTTP(httptest.NewRecorder(), tenantReq("proj-c", fs), polNoop)
	if got := fs.GetString("backendUrl"); got != "" {
		t.Errorf("a project with no map of its own read %q", got)
	}
}

func TestKVMMapNameCannotLeaveItsDocument(t *testing.T) {
	for _, name := range []string{"../apps", "a/b", "__x"} {
		k := &KVM{MapName: name}
		if err := k.Provision(polCtx()); err == nil {
			t.Errorf("map_name %q provisioned", name)
		}
	}
}

func TestQuotaCountersAreScopedByProject(t *testing.T) {
	q := &Quota{Allow: 1, Interval: 3600, PolicyName: "Q"}
	if q.counterKey("proj-a", "id") == q.counterKey("proj-b", "id") {
		t.Error("two projects share a quota counter")
	}
	other := &Quota{Allow: 1, Interval: 3600, PolicyName: "Other"}
	if q.counterKey("proj-a", "id") == other.counterKey("proj-a", "id") {
		t.Error("two policies in one project share a quota counter")
	}
}

func TestCheckAudienceBinding(t *testing.T) {
	ok := [][2]string{{"https://svc.example.com/x", "https://svc.example.com"}, {"https://SVC.example.com/x", "https://svc.example.com/"}}
	for _, c := range ok {
		if err := checkAudienceBinding(c[0], c[1]); err != nil {
			t.Errorf("checkAudienceBinding(%q, %q) = %v", c[0], c[1], err)
		}
	}
	bad := [][2]string{
		{"https://a.example.com/x", "https://b.example.com"},
		{"http://a.example.com/x", "https://a.example.com"},
		{"https://{flowvar.host}/x", "https://a.example.com"},
		{"https://a.example.com", "not a url"},
	}
	for _, c := range bad {
		if err := checkAudienceBinding(c[0], c[1]); err == nil {
			t.Errorf("checkAudienceBinding(%q, %q) accepted", c[0], c[1])
		}
	}
}

// FuzzAUTH2AudienceBindingSameHost: when checkAudienceBinding accepts a
// target, the target is https and its host is the audience's host.
func FuzzAUTH2AudienceBindingSameHost(f *testing.F) {
	for _, s := range [][2]string{
		{"https://svc.example.com/x", "https://svc.example.com"},
		{"https://svc.example.com@evil.example/x", "https://svc.example.com"},
		{"https://evil.example/svc.example.com", "https://svc.example.com"},
		{"https://SVC.example.com:8443/", "https://svc.example.com"},
		{"http://svc.example.com/", "https://svc.example.com"},
		{"https://svc.example.com\\@evil.example/", "https://svc.example.com"},
		{"https://{flowvar.h}/x", "https://svc.example.com"},
	} {
		f.Add(s[0], s[1])
	}
	f.Setenv("CADDYGEE_BYPASS_IDTOKEN", "")
	f.Fuzz(func(t *testing.T, target, audience string) {
		if checkAudienceBinding(target, audience) != nil {
			return
		}
		tu, err := url.Parse(target)
		if err != nil || tu.Scheme != "https" {
			t.Fatalf("binding accepted %q for %q without https", target, audience)
		}
		au, _ := url.Parse(strings.TrimSpace(audience))
		if !strings.EqualFold(tu.Hostname(), au.Hostname()) || tu.Hostname() == "" {
			t.Fatalf("binding accepted target host %q for audience host %q", tu.Hostname(), au.Hostname())
		}
	})
}
