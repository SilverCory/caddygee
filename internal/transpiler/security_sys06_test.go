package transpiler_test

import (
	"testing"

	"caddygee/internal/transpiler"
)

func TestSecurity_SYS06_MergedConfigRejectsAmbiguousPathsFirst(t *testing.T) {
	cfg := mergeAndAdapt(t, transpiler.Options{CloudRun: true})
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	if len(servers) == 0 {
		t.Fatalf("no servers in adapted config: %v", cfg)
	}
	for name, s := range servers {
		routes, _ := s.(map[string]any)["routes"].([]any)
		if len(routes) == 0 {
			t.Fatalf("server %s has no routes", name)
		}
		first, _ := routes[0].(map[string]any)
		if _, matched := first["match"]; matched {
			t.Errorf("server %s: first route has a matcher; the path guard must run on every request", name)
		}
		handlers, _ := first["handle"].([]any)
		// Only the access log may run before the guard, so rejected requests
		// are logged.
		if len(handlers) > 0 && handlers[0].(map[string]any)["handler"] == "access_log" {
			handlers = handlers[1:]
		}
		if len(handlers) == 0 || handlers[0].(map[string]any)["handler"] != "reject_ambiguous_path" {
			t.Errorf("server %s: first handler is %v, want reject_ambiguous_path ahead of every route", name, first["handle"])
		}
	}
}
