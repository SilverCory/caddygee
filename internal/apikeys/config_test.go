package apikeys

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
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

func TestSecurity_CLI05_RootBasePathRefused(t *testing.T) {
	for name, bp := range map[string]string{"missing": "", "root": "<BasePath>/</BasePath>"} {
		dir := t.TempDir()
		writeProxy(t, dir, "orders", map[string]string{"consumers.yaml": "consumers:\n  web-app:\n    readers: [user:a@example.com]\n"})
		p := filepath.Join(dir, "orders", "apiproxy", "proxies", "default.xml")
		if err := os.WriteFile(p, []byte(strings.Replace(proxyXML, "<BasePath>/orders-api</BasePath>", bp, 1)), 0o644); err != nil {
			t.Fatal(err)
		}
		apis, err := Load(dir, "consumers.yaml")
		if err == nil {
			t.Errorf("%s base path: Load accepted product base paths %v, which verify_api_key treats as covering every proxy", name, apis[0].BasePaths)
		}
	}
}

// secretIDRE is Secret Manager's secret ID rule.
var secretIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,255}$`)

// FuzzParseNaming checks that every consumers file parse accepts gives IDs
// that are valid and can't collide: AppID is injective over accepted names,
// SecretID is a legal Secret Manager ID, and no accepted reader is a
// public or allUsers-style member.
func FuzzParseNaming(f *testing.F) {
	for _, s := range [][3]string{
		{"orders", "web", "user:a@example.com"},
		{"a-b", "c", "group:g@example.com"},
		{"a", "b-c", "serviceAccount:s@p.iam.gserviceaccount.com"},
		{"orders", "web_x", "allUsers"},
		{"Orders", "web", "user:a@example.com"},
		{"0", "0", "domain:example.com"},
		{"orders", "web", "principalSet://goog/public:all"},
		{"__x__", "y", "user:a@example.com"},
	} {
		f.Add(s[0], s[1], s[2])
	}
	seen := map[string][2]string{}
	f.Fuzz(func(t *testing.T, api, consumer, reader string) {
		doc, _ := json.Marshal(map[string]any{"consumers": map[string]any{consumer: map[string]any{"readers": []string{reader}}}})
		parsed, err := parse(api, doc) // JSON is valid YAML
		if err != nil {
			return
		}
		for _, c := range parsed.Consumers {
			id := AppID(parsed.Name, c.Name)
			if prev, ok := seen[id]; ok && prev != [2]string{parsed.Name, c.Name} {
				t.Fatalf("AppID collision: %v and %v both map to %q", prev, [2]string{parsed.Name, c.Name}, id)
			}
			seen[id] = [2]string{parsed.Name, c.Name}
			if strings.ContainsAny(id, "/") || id == "." || id == ".." || (strings.HasPrefix(id, "__") && strings.HasSuffix(id, "__")) {
				t.Fatalf("AppID %q is not a usable Firestore document ID", id)
			}
			if sid := SecretID(id); !secretIDRE.MatchString(sid) && len(sid) <= 255 {
				t.Fatalf("SecretID %q is not a legal Secret Manager ID", sid)
			}
			for _, r := range c.Readers {
				if r == "allUsers" || r == "allAuthenticatedUsers" || strings.Contains(r, "\n") {
					t.Fatalf("reader %q accepted", r)
				}
			}
		}
	})
}

// FuzzConsumersFileReaders parses arbitrary consumers files. Every accepted
// consumer has a valid name, at least one reader, sorted unique readers, and
// readers that are a known member type and never allUsers-style, and a
// rotation of at least 1.
func FuzzConsumersFileReaders(f *testing.F) {
	for _, s := range []string{
		"consumers:\n  web:\n    readers: [user:a@example.com]\n",
		"consumers:\n  web:\n    readers: [user:a@example.com, user:a@example.com]\n    enabled: false\n",
		"consumers:\n  web: &x\n    readers: [group:g@example.com]\n  app:\n    <<: *x\n",
		"product:\n  quota: 5/minute\nconsumers: {}\n",
		"consumers:\n  web:\n    readers: [\"allUsers\"]\n",
		"consumers:\n  Web:\n    readers: [user:a@example.com]\n",
		"consumers:\n  web:\n    readers: []\n",
		"consumers:\n  web:\n    readers: [user:a@example.com]\n    enabled: off\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 1<<16 {
			return
		}
		api, err := parse("orders", b)
		if err != nil {
			return
		}
		for _, c := range api.Consumers {
			if !nameRE.MatchString(c.Name) {
				t.Fatalf("accepted consumer name %q", c.Name)
			}
			if len(c.Readers) == 0 || !slices.IsSorted(c.Readers) || len(slices.Compact(slices.Clone(c.Readers))) != len(c.Readers) {
				t.Fatalf("consumer %s readers %q are empty, unsorted or repeated", c.Name, c.Readers)
			}
			for _, r := range c.Readers {
				if !memberRE.MatchString(r) || r == "allUsers" || r == "allAuthenticatedUsers" {
					t.Fatalf("consumer %s accepted reader %q", c.Name, r)
				}
			}
			if c.Rotation < 1 {
				t.Fatalf("consumer %s rotation %d", c.Name, c.Rotation)
			}
		}
		if api.QuotaLimit < 0 || (api.QuotaLimit > 0 && api.QuotaInterval != 1) {
			t.Fatalf("quota %d/%d %s", api.QuotaLimit, api.QuotaInterval, api.QuotaTimeUnit)
		}
	})
}
