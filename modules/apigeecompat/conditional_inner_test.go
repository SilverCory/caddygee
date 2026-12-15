package apigeecompat_test

import (
	"encoding/json"
	"strings"
	"testing"
)

// innerHandlerSamples are directives as the transpiler writes them, with every
// setting their parsers accept.
var innerHandlerSamples = map[string]string{
	"cors": `cors {
				allow_origins https://a.example https://b.example
				allow_methods GET POST
				allow_headers authorization content-type
				expose_headers x-request-id
				max_age 600
				allow_credentials
			}`,
	"raise_fault": `raise_fault {
				status_code 403
				body "denied"
			}`,
	"spike_arrest": `spike_arrest {
				rate 30ps
			}`,
	"verify_api_key": `verify_api_key {
				api_key_ref request.header.x-api-key
				policy_name VA-Orders
				collection api_keys
				base_path /orders
				passthrough
			}`,
	"extract_vars": `extract_vars {
				prefix ev
				header_pattern x-id {id}
				path_pattern /orders/{order}
				ignore_unresolved
			}`,
	"quota": `quota {
				allow 100
				interval 60
				interval_ref request.header.x-interval
				identifier_ref request.header.x-client
				policy_name Q-Orders
			}`,
	"kvm": `kvm {
				map_name config
				cache_ttl_seconds 60
			}`,
	"assign_message": `assign_message {
				phase response
				set_header X-A "1"
				add_header X-B "2"
				remove_header X-Internal
				set_body "hello"
			}`,
	"service_callout": `service_callout {
				target_url https://callout.example/check
				method POST
				response_var callout.response
				timeout_seconds 5
			}`,
	"google_auth": `google_auth https://backend.example`,
	"google_auth header": `google_auth https://backend.example {
					header X-Serverless-Authorization
				}`,
	"respond": `respond "denied" 403`,
	"uri":     `uri strip_prefix /orders`,
}

// TestWhenInnerHandlerMatchesTopLevel checks that a handler inside a when block
// is configured exactly as it is on its own. A when block that drops a
// handler's settings, such as a CORS origin list, changes what it enforces.
func TestWhenInnerHandlerMatchesTopLevel(t *testing.T) {
	for name, directive := range innerHandlerSamples {
		t.Run(name, func(t *testing.T) {
			plain := trnAdaptSite(t, "\troute /orders* {\n\t\t"+directive+"\n\t}")
			wrapped := trnAdaptSite(t, "\troute /orders* {\n\t\twhen \"request.verb = \\\"GET\\\"\" {\n\t\t\t"+directive+"\n\t\t}\n\t}")

			var want, got map[string]any
			trnFindKey(plain, "handler", func(p map[string]any) {
				if p["handler"] != "subroute" && want == nil {
					want = p
				}
			})
			trnFindKey(wrapped, "condition", func(p map[string]any) { got, _ = p["inner"].(map[string]any) })
			if want == nil || got == nil {
				t.Fatalf("handler not found: plain %v, wrapped %v", want, got)
			}
			w, _ := json.Marshal(want)
			g, _ := json.Marshal(got)
			if string(w) != string(g) {
				t.Errorf("inside when:\n got  %s\n want %s", g, w)
			}
		})
	}
}

func TestWhenRejectsSeveralHandlers(t *testing.T) {
	_, err := trnAdaptSiteErr(`
	route /orders* {
		when "request.verb = \"GET\"" {
			spike_arrest 10ps
			raise_fault {
				status_code 429
			}
		}
	}`)
	if err == nil || !strings.Contains(err.Error(), "takes one handler") {
		t.Fatalf("err = %v, want a one-handler error", err)
	}
}
