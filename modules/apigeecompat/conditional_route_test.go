package apigeecompat_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig"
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
