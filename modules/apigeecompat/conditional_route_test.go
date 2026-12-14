package apigeecompat_test

import (
	"caddygee/modules/apigeecompat"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

func TestSecurity_TRN07_WhenInnerRouteKeepsOrder(t *testing.T) {
	cfg := trnAdaptSite(t, `
	route /orders* {
		when "request.header.x-env = \"a\"" {
			route {
				assign_message {
					set_header X-A "1"
				}
				raise_fault {
					status_code 401
				}
				assign_message {
					phase response
					remove_header X-Internal
				}
				reverse_proxy https://a.example.com
			}
		}
		respond 404
	}`)
	var inner map[string]any
	trnFindKey(cfg, "condition", func(p map[string]any) { inner, _ = p["inner"].(map[string]any) })
	if inner == nil || inner["handler"] != "subroute" {
		t.Fatalf("when inner is %v, want a subroute", inner)
	}
	raw, _ := json.Marshal(inner)
	s := string(raw)
	order := []string{`"set_headers"`, `"raise_fault"`, `"remove_headers"`, `"reverse_proxy"`}
	last := -1
	for _, k := range order {
		i := strings.Index(s, k)
		if i < 0 || i < last {
			t.Fatalf("inner route lost written order at %s: %s", k, s)
		}
		last = i
	}
}

func TestSecurity_TRN07_WhenInnerRouteRejectsMatcher(t *testing.T) {
	_, err := trnAdaptSiteErr(`
	route /orders* {
		when "request.verb = \"GET\"" {
			route /x {
				respond 200
			}
		}
	}`)
	if err == nil {
		t.Fatal("a matcher on a when inner route was accepted")
	}
}

func trnAdaptSiteErr(body string) ([]byte, error) {
	src := "{\n\tadmin off\n}\n:1 {\n" + body + "\n}\n"
	out, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(src), nil)
	return out, err
}

func trnAdaptSite(t *testing.T, body string) map[string]any {
	t.Helper()
	src := "{\n\tadmin off\n}\n:1 {\n" + body + "\n}\n"
	out, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(src), nil)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatal(err)
	}
	return cfg
}

func trnFindKey(v any, key string, fn func(parent map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		if _, ok := x[key]; ok {
			fn(x)
		}
		for _, val := range x {
			trnFindKey(val, key, fn)
		}
	case []any:
		for _, e := range x {
			trnFindKey(e, key, fn)
		}
	}
}

func TestSecurity_TRN06_CaddyfileKeepsQuotedLiterals(t *testing.T) {
	cfg := trnAdaptSite(t, "\troute {\n\t\twhen request.header.x-mode = \"a b\" {\n\t\t\traise_fault {\n\t\t\t\tstatus_code 401\n\t\t\t}\n\t\t}\n\t}")
	var cond string
	trnFindKey(cfg, "condition", func(p map[string]any) { cond, _ = p["condition"].(string) })
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("X-Mode", "a b")
	if !apigeecompat.EvalCondition(cond, r, nil) {
		t.Errorf(`when request.header.x-mode = "a b" lost its quotes in the Caddyfile (became %q) and no longer matches "a b"`, cond)
	}
}
