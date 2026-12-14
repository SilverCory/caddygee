package transpiler

import "testing"

func TestNormaliseCondition(t *testing.T) {
	cases := map[string]string{
		"request.verb = \"GET\"":                           `request.verb = "GET"`,
		"(request.verb = \"GET\")":                         `request.verb = "GET"`,
		"( request.verb = \"GET\" )":                       `request.verb = "GET"`,
		"\n  (request.verb = \"GET\")\n\tand\n  x = \"1\"": `(request.verb = "GET") and x = "1"`,
		`(a = "1") and (b = "2")`:                          `(a = "1") and (b = "2")`,
		`((a = "1") and (b = "2"))`:                        `(a = "1") and (b = "2")`,
		"request.header.x = \"a  b\"":                      `request.header.x = "a  b"`,
		"request.header.x = \"a\n\tb\"":                    "request.header.x = \"a\n\tb\"",
		`(x = "(") or (y = ")")`:                           `(x = "(") or (y = ")")`,
		`(x = ")" or y = "(")`:                             `x = ")" or y = "("`,
		`proxy.pathsuffix ~~ "/users/\d+"`:                 `proxy.pathsuffix ~~ "/users/\d+"`,
		`x = "say \"a  b\""`:                               `x = "say \"a  b\""`,
		`x = 'it\'s  ok'`:                                  `x = 'it\'s  ok'`,
		"x = \"unterminated  (":                            "x = \"unterminated  (",
	}
	for in, want := range cases {
		if got := normaliseCondition(in); got != want {
			t.Errorf("normaliseCondition(%q) = %q, want %q", in, got, want)
		}
	}
}
