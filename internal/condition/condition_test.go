package condition_test

import (
	"testing"

	"caddygee/internal/condition"
)

func TestParse_VerbEqual(t *testing.T) {
	node, err := condition.Parse(`request.verb = "GET"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c, ok := node.(condition.Comparison)
	if !ok {
		t.Fatalf("expected Comparison, got %T", node)
	}
	if c.Left != "request.verb" || c.Op != "=" || c.Right != "GET" {
		t.Errorf("got {%q %q %q}", c.Left, c.Op, c.Right)
	}
}

func TestParse_AndExpression(t *testing.T) {
	node, err := condition.Parse(`(request.verb = "GET") and (proxy.pathsuffix MatchesPath "/users")`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	bin, ok := node.(condition.BinaryOp)
	if !ok {
		t.Fatalf("expected BinaryOp, got %T", node)
	}
	if bin.Op != "and" {
		t.Errorf("expected op=and, got %q", bin.Op)
	}
}

func TestParse_OrExpression(t *testing.T) {
	node, err := condition.Parse(`request.verb = "GET" or request.verb = "HEAD"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	bin, ok := node.(condition.BinaryOp)
	if !ok {
		t.Fatalf("expected BinaryOp, got %T", node)
	}
	if bin.Op != "or" {
		t.Errorf("expected op=or, got %q", bin.Op)
	}
}

func TestParse_NotExpression(t *testing.T) {
	node, err := condition.Parse(`not request.verb = "DELETE"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if _, ok := node.(condition.UnaryOp); !ok {
		t.Fatalf("expected UnaryOp, got %T", node)
	}
}

func TestParse_Empty(t *testing.T) {
	node, err := condition.Parse("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if node != nil {
		t.Errorf("expected nil node for empty string, got %T", node)
	}
}

func TestParse_PathSuffix(t *testing.T) {
	node, err := condition.Parse(`proxy.pathsuffix = "/users"`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	c, ok := node.(condition.Comparison)
	if !ok {
		t.Fatalf("expected Comparison, got %T", node)
	}
	if c.Right != "/users" {
		t.Errorf("right operand: got %q, want %q", c.Right, "/users")
	}
}

func TestParse_StartsWith(t *testing.T) {
	node, err := condition.Parse(`proxy.pathsuffix StartsWith "/api"`)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	c, ok := node.(condition.Comparison)
	if !ok {
		t.Fatalf("expected Comparison, got %T", node)
	}
	if c.Op != "StartsWith" {
		t.Errorf("op: got %q, want %q", c.Op, "StartsWith")
	}
}

func TestParse_LiteralEscapes(t *testing.T) {
	node, err := condition.Parse(`request.header.x = "a\"b\\c"`)
	if err != nil {
		t.Fatal(err)
	}
	if got := node.(condition.Comparison).Right; got != `a"b\\c` {
		t.Errorf("literal = %q, want %q", got, `a"b\\c`)
	}
}

func trnParseNoPanic(expr string) (err error, panicked any) {
	defer func() { panicked = recover() }()
	_, err = condition.Parse(expr)
	return err, nil
}

func TestSecurity_TRN11_MalformedConditionReturnsError(t *testing.T) {

	for _, expr := range []string{
		`request.verb = "GET`,
		`request.verb = "GET\`,
		`request.header.x = "a"b"`,
		`"`,
		`'`,
		`(request.verb = "GET"`,
	} {
		err, p := trnParseNoPanic(expr)
		if p != nil {
			t.Errorf("condition.Parse(%q) panicked: %v", expr, p)
			continue
		}
		if err == nil {
			t.Errorf("condition.Parse(%q) accepted a malformed condition", expr)
		}
	}
}

func FuzzConditionParseNeverPanics(f *testing.F) {

	for _, s := range []string{`request.verb = "GET"`, `a = "b`, `x = 'y\`, `NOT (a = "b") and c`, `((`, `"`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, expr string) {
		if _, p := trnParseNoPanic(expr); p != nil {
			t.Fatalf("condition.Parse(%q) panicked: %v", expr, p)
		}
	})
}
