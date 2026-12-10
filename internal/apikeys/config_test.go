package apikeys

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const proxyXML = `<ProxyEndpoint name="default">
  <HTTPProxyConnection><BasePath>/ola</BasePath></HTTPProxyConnection>
  <RouteRules><RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule></RouteRules>
</ProxyEndpoint>`

const targetXML = `<TargetEndpoint name="default">
  <HTTPTargetConnection><URL>https://example.com</URL></HTTPTargetConnection>
</TargetEndpoint>`

func writeProxy(t *testing.T, dir, api, apiKeys string) {
	t.Helper()
	for path, body := range map[string]string{
		"apiproxy/proxies/default.xml": proxyXML,
		"apiproxy/targets/default.xml": targetXML,
		FileName:                       apiKeys,
	} {
		if body == "" {
			continue
		}
		p := filepath.Join(dir, api, path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	writeProxy(t, dir, "ola-api", `
product:
  quota: 200/minute
consumers:
  app-bff:
    environments: [preview, preprod]
    readers: [serviceAccount:bff@p.iam.gserviceaccount.com, group:team@example.com, group:team@example.com]
    rotation: 2
  ola-john:
    environments: [preview]
    readers: [user:john@example.com]
    enabled: false
`)
	writeProxy(t, dir, "no-keys", "")

	apis, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(apis) != 1 {
		t.Fatalf("got %d APIs, want 1 (folders without consumers.yaml are skipped)", len(apis))
	}
	api := apis[0]
	if api.Name != "ola-api" || !slices.Equal(api.BasePaths, []string{"/ola"}) {
		t.Errorf("api = %+v", api)
	}
	if api.QuotaLimit != 200 || api.QuotaInterval != 1 || api.QuotaTimeUnit != "minute" {
		t.Errorf("quota = %d/%d %s", api.QuotaLimit, api.QuotaInterval, api.QuotaTimeUnit)
	}
	bff, john := api.Consumers[0], api.Consumers[1]
	if bff.Name != "app-bff" || bff.Rotation != 2 || !bff.Enabled ||
		!slices.Equal(bff.Readers, []string{"group:team@example.com", "serviceAccount:bff@p.iam.gserviceaccount.com"}) {
		t.Errorf("app-bff = %+v", bff)
	}
	if john.Rotation != 1 || john.Enabled {
		t.Errorf("ola-john = %+v; want rotation 1 by default and disabled", john)
	}
}

func TestLoadReportsEveryError(t *testing.T) {
	dir := t.TempDir()
	writeProxy(t, dir, "ola-api", `
product:
  quota: lots
consumers:
  Bad_Name:
    environments: [preview]
    readers: [john@example.com]
  no-env:
    readers: [user:a@example.com]
`)
	writeProxy(t, dir, "other-api", "consumers:\n  x:\n    environment: [preview]\n")

	_, err := Load(dir)
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{
		"product.quota",
		"consumers.Bad_Name: consumer names",
		`reader "john@example.com"`,
		"consumers.no-env: environments is required",
		"other-api",
		"field environment not found",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q:\n%v", want, err)
		}
	}
}
