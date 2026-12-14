package transpiler_test

import (
	"caddygee/internal/apigee"
	"caddygee/internal/transpiler"
	_ "caddygee/modules/apigeecompat"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	_ "github.com/caddyserver/caddy/v2/modules/standard"
)

// trnDeny stands in for an authentication policy: it rejects every request it runs on.
const trnDeny = `<RaiseFault name="Deny"><FaultResponse><Set><StatusCode>401</StatusCode><Payload>trn-denied</Payload></Set></FaultResponse></RaiseFault>`

const trnDenyStep = `<Request><Step><Name>Deny</Name></Step></Request>`

// trnBundle describes one Apigee proxy bundle written by trnWriteBundle.
type trnBundle struct {
	Base      string
	PreFlow   string // inner XML of <PreFlow>
	PostFlow  string // inner XML of <PostFlow>
	Flows     string // inner XML of <Flows>
	Target    string // upstream URL
	TargetXML string // inner XML of <TargetEndpoint> before HTTPTargetConnection
	Policies  map[string]string
}

func trnWriteBundle(t testing.TB, b trnBundle) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "apiproxy")
	if b.Target == "" {
		b.Target = "http://127.0.0.1:9"
	}
	files := map[string]string{
		"proxies/default.xml": `<ProxyEndpoint name="default">
<HTTPProxyConnection><BasePath>` + b.Base + `</BasePath></HTTPProxyConnection>
<PreFlow>` + b.PreFlow + `</PreFlow>
<Flows>` + b.Flows + `</Flows>
<PostFlow>` + b.PostFlow + `</PostFlow>
<RouteRule name="default"><TargetEndpoint>default</TargetEndpoint></RouteRule>
</ProxyEndpoint>`,
		"targets/default.xml": `<TargetEndpoint name="default">` + b.TargetXML +
			`<HTTPTargetConnection><URL>` + b.Target + `</URL></HTTPTargetConnection></TargetEndpoint>`,
		"policies/Deny.xml": trnDeny,
	}
	for name, body := range b.Policies {
		files["policies/"+name+".xml"] = body
	}
	for p, body := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// trnFragment transpiles a bundle dir to a Caddyfile fragment. A transpile
// error is returned rather than failing, because refusing a bundle is an
// acceptable fix for most findings.
func trnFragment(t testing.TB, dir string) (string, error) {
	t.Helper()
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		return "", err
	}
	return transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true})
}

func trnSite(port, body string) string {
	return "{\n\tadmin off\n\tauto_https off\n}\n:" + port + " {\n" + body + "\n}\n"
}

// trnAdapt adapts a site body (fragments) to Caddy JSON.
func trnAdapt(body string) ([]byte, error) {
	out, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(trnSite("1", body)), nil)
	return out, err
}

func trnFreePort(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return fmt.Sprint(l.Addr().(*net.TCPAddr).Port)
}

var trnCaddyMu sync.Mutex

// trnLoad runs Caddy in-process with cfgJSON until the test ends.
func trnLoad(t *testing.T, cfgJSON []byte) {
	t.Helper()
	trnCaddyMu.Lock()
	if err := caddy.Load(cfgJSON, true); err != nil {
		trnCaddyMu.Unlock()
		t.Fatalf("caddy.Load: %v", err)
	}
	t.Cleanup(func() {
		_ = caddy.Stop()
		trnCaddyMu.Unlock()
	})
}

// trnServe runs the given fragments in one site block, as the deploy server
// merges them, and returns the base URL.
func trnServe(t *testing.T, fragments ...string) string {
	t.Helper()
	port := trnFreePort(t)
	cfg, _, err := caddyconfig.GetAdapter("caddyfile").Adapt([]byte(trnSite(port, strings.Join(fragments, "\n"))), nil)
	if err != nil {
		t.Fatalf("adapt: %v", err)
	}
	trnLoad(t, cfg)
	return "http://127.0.0.1:" + port
}

// trnBackend is an upstream that records what reached it.
type trnBackend struct {
	*httptest.Server
	mu   sync.Mutex
	hits []string
}

func newTRNBackend(t *testing.T, name string) *trnBackend {
	b := &trnBackend{}
	b.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.hits = append(b.hits, r.Method+" "+r.URL.Path)
		b.mu.Unlock()
		fmt.Fprintf(w, "%s saw %s %s x-post=%q", name, r.Method, r.URL.Path, r.Header.Get("X-Post"))
	}))
	t.Cleanup(b.Close)
	return b
}

func (b *trnBackend) count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.hits)
}

func trnDo(t *testing.T, method, url string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := &http.Client{Timeout: 10 * time.Second}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

// trnServeBundle transpiles b and serves it; a transpile error skips the
// behavioural check because refusing the bundle is an acceptable fix.
func trnServeBundle(t *testing.T, b trnBundle) (string, bool) {
	t.Helper()
	frag, err := trnFragment(t, trnWriteBundle(t, b))
	if err != nil {
		t.Logf("transpile refused the bundle (acceptable): %v", err)
		return "", false
	}
	return trnServe(t, frag), true
}

func trnWalk(v any, fn func(key string, val any, inNot bool), inNot bool) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			fn(k, val, inNot)
			trnWalk(val, fn, inNot || k == "not")
		}
	case []any:
		for _, e := range x {
			trnWalk(e, fn, inNot)
		}
	}
}

func xmlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '<':
			b.WriteString("&lt;")
		case r == '>':
			b.WriteString("&gt;")
		case r == '&':
			b.WriteString("&amp;")
		case r == '"':
			b.WriteString("&quot;")
		case r == '\n' || r == '\r' || r == '\t':
			fmt.Fprintf(&b, "&#%d;", r)
		case r < 0x20 || r == 0xFFFE || r == 0xFFFF || (r >= 0xD800 && r <= 0xDFFF):
			// not representable in XML 1.0
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// trnServeJSON emits b with the JSON emitter and runs it; it returns the base URL.
func trnServeJSON(t *testing.T, b trnBundle) string {
	t.Helper()
	bundle, err := apigee.ParseBundle(trnWriteBundle(t, b))
	if err != nil {
		t.Fatal(err)
	}
	port := trnFreePort(t)
	out, err := transpiler.Emit(bundle, transpiler.Options{Format: "json", ListenAddress: "127.0.0.1:" + port})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal([]byte(out), &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["admin"] = map[string]any{"disabled": true}
	raw, _ := json.Marshal(cfg)
	trnLoad(t, raw)
	return "http://127.0.0.1:" + port
}

func trn2Transpile(t *testing.T, dir string, skip ...string) (string, error) {
	t.Helper()
	bundle, err := apigee.ParseBundle(dir)
	if err != nil {
		return "", err
	}
	return transpiler.Emit(bundle, transpiler.Options{Format: "caddyfile", Fragment: true, SkipPolicies: skip})
}

// trn07Backend echoes the X-Order request header values, comma-joined, in
// its body and in an X-Seen response header.
func trn07Backend(t *testing.T, name string) *httptest.Server {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen := strings.Join(r.Header.Values("X-Order"), ",")
		w.Header().Set("X-Seen", seen)
		w.Header().Set("X-Internal-Secret", "s3cr3t")
		_, _ = w.Write([]byte(name + ":" + seen))
	}))
	t.Cleanup(s.Close)
	return s
}

func trn07Get(t *testing.T, url string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			break
		}
	}
	return resp, b.String()
}

// trn07WriteFiles writes an apiproxy directory from relative paths to XML.
func trn07WriteFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "apiproxy")
	for p, body := range files {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func testdataPath(parts ...string) string {
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..", "testdata")
	return filepath.Join(append([]string{root}, parts...)...)
}

func authTranspile(t *testing.T, bundle string) (string, error) {
	t.Helper()
	b, err := apigee.ParseBundle(testdataPath("security", "AUTH", bundle, "apiproxy"))
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	return transpiler.Emit(b, transpiler.Options{Format: "caddyfile", Fragment: true})
}
