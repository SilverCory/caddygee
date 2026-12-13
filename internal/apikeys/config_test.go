package apikeys

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const proxyXML = `<ProxyEndpoint name="default">
  <HTTPProxyConnection><BasePath>/orders-api</BasePath></HTTPProxyConnection>
  <RouteRules><RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule></RouteRules>
</ProxyEndpoint>`

const targetXML = `<TargetEndpoint name="default">
  <HTTPTargetConnection><URL>https://example.com</URL></HTTPTargetConnection>
</TargetEndpoint>`

func writeProxy(t *testing.T, dir, api string, files map[string]string) {
	t.Helper()
	files["apiproxy/proxies/default.xml"] = proxyXML
	files["apiproxy/targets/default.xml"] = targetXML
	for path, body := range files {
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
	writeProxy(t, dir, "orders-api", map[string]string{
		"consumers-preview.yaml": `
product:
  quota: 200/minute
consumers:
  app-bff:
    readers: [serviceAccount:bff@p.iam.gserviceaccount.com, group:team@example.com, group:team@example.com]
    rotation: 2
  orders-partner:
    readers: [user:partner@example.com]
    enabled: false
`,
		"consumers-prod.yaml": "consumers:\n  prod-only:\n    readers: [user:p@example.com]\n",
	})
	writeProxy(t, dir, "no-keys", map[string]string{})
	writeProxy(t, dir, "empty", map[string]string{"consumers-preview.yaml": ""})

	apis, err := Load(dir, "consumers-preview.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(apis) != 2 || apis[0].Name != "empty" || len(apis[0].Consumers) != 0 {
		t.Fatalf("got %+v; want the empty file loaded with no consumers, and folders without the file skipped", apis)
	}
	api := apis[1]
	if api.Name != "orders-api" || !slices.Equal(api.BasePaths, []string{"/orders-api"}) {
		t.Errorf("api = %+v", api)
	}
	if api.QuotaLimit != 200 || api.QuotaInterval != 1 || api.QuotaTimeUnit != "minute" {
		t.Errorf("quota = %d/%d %s", api.QuotaLimit, api.QuotaInterval, api.QuotaTimeUnit)
	}
	if len(api.Consumers) != 2 {
		t.Fatalf("consumers = %+v; want only consumers-preview.yaml's", api.Consumers)
	}
	bff, partner := api.Consumers[0], api.Consumers[1]
	if bff.Name != "app-bff" || bff.Rotation != 2 || !bff.Enabled ||
		!slices.Equal(bff.Readers, []string{"group:team@example.com", "serviceAccount:bff@p.iam.gserviceaccount.com"}) {
		t.Errorf("app-bff = %+v", bff)
	}
	if partner.Rotation != 1 || partner.Enabled {
		t.Errorf("orders-partner = %+v; want rotation 1 by default and disabled", partner)
	}
}

func TestLoadRejectsPathAsFileName(t *testing.T) {
	for _, name := range []string{"", "../consumers.yaml", "sub/consumers.yaml", ".hidden"} {
		if _, err := Load(t.TempDir(), name); err == nil {
			t.Errorf("Load with file name %q: want an error", name)
		}
	}
}

func TestLoadReportsEveryError(t *testing.T) {
	dir := t.TempDir()
	writeProxy(t, dir, "orders-api", map[string]string{DefaultFileName: `
product:
  quota: lots
consumers:
  Bad_Name:
    readers: [partner@example.com]
  no-readers: {}
`})
	writeProxy(t, dir, "other-api", map[string]string{DefaultFileName: "consumers:\n  x:\n    environments: [preview]\n"})

	_, err := Load(dir, DefaultFileName)
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{
		"product.quota",
		"consumers.Bad_Name: consumer names",
		`reader "partner@example.com"`,
		"consumers.no-readers: readers is required",
		"other-api",
		"field environments not found",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q:\n%v", want, err)
		}
	}
}
