package apigeecompat_test

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"

	"caddygee/internal/securitytest"
	"caddygee/modules/apigeecompat"
)

// ---------------------------------------------------------------------------
// TRN-06: the when evaluator
// ---------------------------------------------------------------------------

func TestSecurity_TRN06_UnknownOperatorNotTruthy(t *testing.T) {
	securitytest.Open(t, "TRN-06")
	r := httptest.NewRequest("GET", "/admin/users", nil)
	for _, expr := range []string{
		`proxy.pathsuffix ~~ "^/public/.*"`,
		`proxy.pathsuffix JavaRegex "^/public/.*"`,
		`proxy.pathsuffix ~ "/public/*"`,
		`proxy.pathsuffix =| "/public"`,
		`request.verb := "post"`,
	} {
		if apigeecompat.EvalCondition(expr, r, nil) {
			t.Errorf("%s is true for GET /admin/users: unknown operator treated as a truthy variable", expr)
		}
		if !apigeecompat.EvalCondition("NOT ("+expr+")", r, nil) {
			t.Errorf("NOT (%s) is false for GET /admin/users, so a guarded auth step would be skipped", expr)
		}
	}
}

func TestSecurity_TRN06_BooleanOperatorsNotIgnored(t *testing.T) {
	securitytest.Open(t, "TRN-06")
	r := httptest.NewRequest("GET", "/x", nil) // no x-internal header
	if apigeecompat.EvalCondition(`request.verb = "GET" && request.header.x-internal = "1"`, r, nil) {
		t.Errorf(`"GET && x-internal = 1" is true without the header: && and its right side were ignored`)
	}
	if !apigeecompat.EvalCondition(`NOT (request.verb = "GET" && request.header.x-internal = "1")`, r, nil) {
		t.Errorf(`NOT (GET && x-internal = 1) is false without the header, so the guarded step is skipped`)
	}
	if !apigeecompat.EvalCondition(`request.verb = "POST" || request.verb = "GET"`, r, nil) {
		t.Errorf(`"POST || GET" is false for GET: || and its right side were ignored`)
	}
}

func TestSecurity_TRN06_EqualsIsCaseSensitive(t *testing.T) {
	securitytest.Open(t, "TRN-06")
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("X-Role", "ADMIN")
	if apigeecompat.EvalCondition(`request.header.x-role = "admin"`, r, nil) {
		t.Errorf(`request.header.x-role = "admin" matched "ADMIN"; Apigee's = is case-sensitive`)
	}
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
	securitytest.Open(t, "TRN-06")
	cfg := trnAdaptSite(t, "\troute {\n\t\twhen request.header.x-mode = \"a b\" {\n\t\t\traise_fault {\n\t\t\t\tstatus_code 401\n\t\t\t}\n\t\t}\n\t}")
	var cond string
	trnFindKey(cfg, "condition", func(p map[string]any) { cond, _ = p["condition"].(string) })
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("X-Mode", "a b")
	if !apigeecompat.EvalCondition(cond, r, nil) {
		t.Errorf(`when request.header.x-mode = "a b" lost its quotes in the Caddyfile (became %q) and no longer matches "a b"`, cond)
	}
}

// FuzzWhenMalformedConditionNeverTrue builds a condition that cannot be fully
// parsed (a complete comparison followed by another operator) and checks the
// evaluator never returns true for it, with or without NOT around it.
func FuzzWhenMalformedConditionNeverTrue(f *testing.F) {
	securitytest.Open(f, "TRN-06")
	f.Add(uint8(0), "GET", uint8(0), uint8(0), "x", uint8(0), "/a")
	f.Add(uint8(1), "/admin/users", uint8(1), uint8(1), "/public/.*", uint8(1), "/admin/users")
	f.Add(uint8(2), "1", uint8(2), uint8(2), "y", uint8(2), "/")
	f.Fuzz(func(t *testing.T, v uint8, lit string, op1, op2 uint8, lit2 string, wrap uint8, path string) {
		vars := []string{"request.verb", "proxy.pathsuffix", "request.header.x-a"}
		ops := []string{"=", "!=", "~~", "JavaRegex", "MatchesPath", "=|", "StartsWith", ">", ":=", "&&", "||"}
		if strings.ContainsAny(lit+lit2, "\"\\") || !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " ?#%\x00\r\n\t") {
			return
		}
		cmp := vars[int(v)%len(vars)] + " " + []string{"=", "!=", "MatchesPath", "StartsWith"}[int(op1)%4] + ` "` + lit + `"`
		bad := cmp + " " + ops[int(op2)%len(ops)] + ` "` + lit2 + `"`
		expr := []string{bad, "NOT (" + bad + ")", "!(" + bad + ")", `request.verb != "X" and NOT (` + bad + ")"}[int(wrap)%4]
		r := httptest.NewRequest("GET", "http://example.com"+path, nil)
		r.Header.Set("X-A", lit)
		if apigeecompat.EvalCondition(expr, r, nil) {
			t.Fatalf("unparseable condition %q evaluated to true for GET %s", expr, path)
		}
	})
}

// ---------------------------------------------------------------------------
// TRN-09: when re-parses inner policies and drops their config
// ---------------------------------------------------------------------------

func TestSecurity_TRN09_WhenKeepsCORSConfig(t *testing.T) {
	securitytest.Open(t, "TRN-09")
	cfg := trnAdaptSite(t, "\troute {\n\t\twhen request.header.origin != null {\n\t\t\tcors {\n\t\t\t\tallow_origins https://app.example.com\n\t\t\t\tallow_credentials true\n\t\t\t}\n\t\t}\n\t}")
	found := false
	trnFindKey(cfg, "inner", func(p map[string]any) {
		inner, _ := p["inner"].(map[string]any)
		found = true
		origins, _ := inner["allow_origins"].([]any)
		if len(origins) != 1 || origins[0] != "https://app.example.com" {
			t.Errorf("cors inside when lost allow_origins (inner = %v); an empty list allows every origin", inner)
		}
	})
	if !found {
		t.Fatal("no when handler in adapted config")
	}
}

func TestSecurity_TRN09_WhenKeepsKVMMapName(t *testing.T) {
	securitytest.Open(t, "TRN-09")
	cfg := trnAdaptSite(t, "\troute {\n\t\twhen request.verb != \"OPTIONS\" {\n\t\t\tkvm {\n\t\t\t\tmap_name orders-config\n\t\t\t\tentry backend \"x\"\n\t\t\t}\n\t\t}\n\t}")
	trnFindKey(cfg, "inner", func(p map[string]any) {
		inner, _ := p["inner"].(map[string]any)
		if inner["map_name"] != "orders-config" {
			t.Errorf("kvm inside when lost map_name (inner = %v), so Firestore values are never read", inner)
		}
	})
}

// ---------------------------------------------------------------------------
// TRN-12: MatchesPath glob matching is super-linear in the request path
// ---------------------------------------------------------------------------

func TestSecurity_TRN12_GlobMatchBoundedOnLongPath(t *testing.T) {
	securitytest.Open(t, "TRN-12")
	path := "/" + strings.Repeat("a/", 16000) // 32 KB, well under Go's 1 MB header limit
	r := httptest.NewRequest("GET", "http://example.com"+path, nil)
	start := time.Now()
	apigeecompat.EvalCondition(`proxy.pathsuffix MatchesPath "/**/a/**/b"`, r, nil)
	if d := time.Since(start); d > 250*time.Millisecond {
		t.Errorf("one MatchesPath evaluation on a 32 KB attacker path took %v; it must be linear-time", d)
	}
}
