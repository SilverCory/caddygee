package transpiler_test

import (
	"encoding/json"
	"strings"
	"testing"
)

// trnHandlerValues adapts frag and returns every string value found under key
// in a handler whose "handler" is name.
func trnHandlerValues(t *testing.T, frag, name, key string) []string {
	t.Helper()
	cfg, err := trnAdapt(frag)
	if err != nil {
		t.Fatalf("fragment does not adapt: %v\n%s", err, frag)
	}
	var root any
	if err := json.Unmarshal(cfg, &root); err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			if x["handler"] == name {
				switch val := x[key].(type) {
				case string:
					out = append(out, val)
				case map[string]any:
					for _, s := range val {
						if str, ok := s.(string); ok {
							out = append(out, str)
						}
					}
				}
			}
			for _, c := range x {
				walk(c)
			}
		case []any:
			for _, c := range x {
				walk(c)
			}
		}
	}
	walk(root)
	return out
}

var trnTrickyValues = []string{
	`plain`,
	`a "quoted" value`,
	`back\slash`,
	`ends with "quote"`,
	"back`tick",
	"two\nlines",
	`{request.header.x}`,
	`}`,
	`{`,
	`# not a comment`,
	`<<EOF`,
	`import /etc/passwd`,
	"tab\there",
	`é ü 日本`,
}

// TestSecurity_TRN01_ValuesRoundTrip checks that a value the transpiler
// accepts reaches the module exactly as written in the bundle.
func TestSecurity_TRN01_ValuesRoundTrip(t *testing.T) {
	for _, v := range trnTrickyValues {
		x := xmlEscape(v)
		cases := []struct {
			name, handler, key string
			b                  trnBundle
		}{
			{"set_header value", "assign_message", "set_headers", trnBundle{
				PreFlow:  `<Request><Step><Name>AM</Name></Step></Request>`,
				Policies: map[string]string{"AM": `<AssignMessage name="AM"><Set><Headers><Header name="X-A">` + x + `</Header></Headers></Set></AssignMessage>`},
			}},
			{"raise_fault payload", "raise_fault", "body", trnBundle{
				PreFlow:  `<Request><Step><Name>RF</Name></Step></Request>`,
				Policies: map[string]string{"RF": `<RaiseFault name="RF"><FaultResponse><Set><StatusCode>400</StatusCode><Payload>` + x + `</Payload></Set></FaultResponse></RaiseFault>`},
			}},
			{"js source", "js_callout", "source", trnBundle{
				PreFlow:  `<Request><Step><Name>JS</Name></Step></Request>`,
				Policies: map[string]string{"JS": `<Javascript name="JS"><Source>` + x + `</Source></Javascript>`},
			}},
			{"step condition", "when", "condition", trnBundle{
				PreFlow: `<Request><Step><Name>Deny</Name><Condition>request.header.x = "` + x + `"</Condition></Step></Request>`,
			}},
		}
		for _, c := range cases {
			c.b.Base = "/orders"
			frag, err := trnFragment(t, trnWriteBundle(t, c.b))
			if err != nil {
				t.Logf("%s %q: refused: %v", c.name, v, err)
				continue
			}
			want := v
			if c.name == "step condition" {
				want = `request.header.x = "` + strings.Join(strings.Fields(v), " ") + `"`
			}
			got := trnHandlerValues(t, frag, c.handler, c.key)
			if len(got) != 1 || got[0] != want {
				t.Errorf("%s %q: module received %q\n%s", c.name, v, got, frag)
			}
		}
	}
}

// TestSecurity_TRN01_UnsafeValuesRefused checks the values Caddyfile can't
// carry fail the transpile with an error naming the policy and field.
func TestSecurity_TRN01_UnsafeValuesRefused(t *testing.T) {
	cases := map[string]struct {
		b    trnBundle
		want string
	}{
		"env placeholder in header value": {trnBundle{
			PreFlow:  `<Request><Step><Name>AM</Name></Step></Request>`,
			Policies: map[string]string{"AM": `<AssignMessage name="AM"><Set><Headers><Header name="X-A">{$SECRET}</Header></Headers></Set></AssignMessage>`},
		}, `policy "AM" Set Header value`},
		"newline in header name": {trnBundle{
			PreFlow:  `<Request><Step><Name>AM</Name></Step></Request>`,
			Policies: map[string]string{"AM": `<AssignMessage name="AM"><Remove><Headers><Header name="X-A&#10;}"/></Headers></Remove></AssignMessage>`},
		}, `policy "AM" Remove Header name`},
		"backtick and escaped quote in payload": {trnBundle{
			PreFlow:  `<Request><Step><Name>RF</Name></Step></Request>`,
			Policies: map[string]string{"RF": "<RaiseFault name=\"RF\"><FaultResponse><Set><StatusCode>400</StatusCode><Payload>a`b\\\"c</Payload></Set></FaultResponse></RaiseFault>"},
		}, `policy "RF" payload`},
		"matcher-like spike rate": {trnBundle{
			PreFlow:  `<Request><Step><Name>SA</Name></Step></Request>`,
			Policies: map[string]string{"SA": `<SpikeArrest name="SA"><Rate>@other</Rate></SpikeArrest>`},
		}, `policy "SA" rate`},
		"placeholder target host": {trnBundle{Target: "http://{http.request.header.x-host}"}, "target URL"},
		"target with path":        {trnBundle{Target: "http://backend.internal/v1"}, "target URL"},
		"policy name with brace":  {trnBundle{PreFlow: `<Request><Step><Name>A{B</Name></Step></Request>`, Policies: map[string]string{"AB": `<AssignMessage name="A{B"/>`}}, "policy name"},
		"base path placeholder":   {trnBundle{Base: "/{path.0}"}, "base path"},
	}
	for name, c := range cases {
		if c.b.Base == "" {
			c.b.Base = "/orders"
		}
		_, err := trnFragment(t, trnWriteBundle(t, c.b))
		if err == nil {
			t.Errorf("%s: transpile succeeded", name)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not name %q", name, err, c.want)
		}
	}
}

// TestSecurity_TRN01_JSSourceFallsBackToBase64 checks JavaScript that no
// Caddyfile quoting can carry still reaches the module unchanged.
func TestSecurity_TRN01_JSSourceFallsBackToBase64(t *testing.T) {
	for _, src := range []string{
		"var s = `x`; var q = \"a\\\"b\";",
		"var t = '{$NOT_AN_ENV}';",
	} {
		frag, err := trnFragment(t, trnWriteBundle(t, trnBundle{
			Base:     "/orders",
			PreFlow:  `<Request><Step><Name>JS</Name><Condition>request.verb = "POST"</Condition></Step><Step><Name>JS2</Name></Step></Request>`,
			Policies: map[string]string{"JS": `<Javascript name="JS"><Source><![CDATA[` + src + `]]></Source></Javascript>`, "JS2": `<Javascript name="JS2"><Source><![CDATA[` + src + `]]></Source></Javascript>`},
		}))
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		if !strings.Contains(frag, "source_base64") {
			t.Errorf("%q: expected base64 source:\n%s", src, frag)
		}
		got := trnHandlerValues(t, frag, "js_callout", "source")
		if len(got) != 2 || got[0] != src || got[1] != src {
			t.Errorf("%q: module received %q", src, got)
		}
	}
}
