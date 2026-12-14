package apigeecompat

import (
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// FuzzAuthCaddyfileParse: parsing never panics, and a value given to an
// enforcement subdirective (audience, issuer, allowed_emails, algorithm,
// api_key_ref) is never silently lost when the parse succeeds.
func FuzzAuthCaddyfileParse(f *testing.F) {
	seeds := [][2]string{
		{"verify_jwt", "policy_name P\naudience a\nissuer i\njwks_uri https://x/jwks"},
		{"verify_jwt", "audience a\naudience b"},
		{"verify_jwt", "algorithm HS256\npublic_key `k`"},
		{"verify_google_idtoken", "policy_name G\naudience https://gw\nallowed_emails a@x b@x\nallowed_emails c@x"},
		{"verify_google_idtoken", "allowed_emails"},
		{"verify_api_key", "api_key_ref request.header.x-api-key\npassthrough"},
		{"google_auth", "audience https://svc"},
		{"verify_jwt", "audience \"a b\"\n}\n{"},
	}
	for _, s := range seeds {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, directive, body string) {
		switch directive {
		case "verify_jwt", "verify_google_idtoken", "verify_api_key", "google_auth":
		default:
			return
		}
		src := directive + " {\n" + body + "\n}"
		toks, err := caddyfile.Tokenize([]byte(src), "fuzz")
		if err != nil {
			return
		}
		h, perr := authParse(t, directive, body)
		if perr != nil || h == nil {
			return
		}
		// Expected values: first token on each line inside the outer block.
		want := map[string][]string{}
		depth, line := 0, -1
		for i, tk := range toks {
			switch tk.Text {
			case "{":
				depth++
				continue
			case "}":
				depth--
				continue
			}
			if depth != 1 || tk.Line == line {
				continue
			}
			line = tk.Line
			var args []string
			for j := i + 1; j < len(toks) && toks[j].Line == tk.Line && toks[j].Text != "{" && toks[j].Text != "}"; j++ {
				args = append(args, toks[j].Text)
			}
			if len(args) > 0 {
				want[tk.Text] = append(want[tk.Text], args...)
			}
		}
		check := func(name, got string) {
			vals := want[name]
			if len(vals) == 0 {
				return
			}
			found := false
			for _, v := range vals {
				if v == got {
					found = true
				}
			}
			if !found {
				t.Errorf("%s %s %v parsed to %q: the configured value was lost\ninput:\n%s", directive, name, vals, got, src)
			}
		}
		switch m := h.(type) {
		case *VerifyJWT:
			check("audience", m.Audience)
			check("issuer", m.Issuer)
			check("algorithm", m.Algorithm)
		case *VerifyGoogleIDToken:
			check("audience", m.Audience)
			for _, e := range want["allowed_emails"] {
				ok := false
				for _, g := range m.AllowedEmails {
					ok = ok || g == e
				}
				if !ok {
					t.Errorf("allowed_emails entry %q lost\ninput:\n%s", e, src)
				}
			}
		case *VerifyAPIKey:
			check("api_key_ref", m.APIKeyRef)
		case *GoogleAuth:
			check("audience", m.Audience)
		}
	})
}
