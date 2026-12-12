package apigeecompat

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// Bounds on bundle-supplied conditions, so a hostile bundle can't make parsing
// or pattern matching expensive.
const (
	maxConditionLen     = 8192
	maxConditionDepth   = 64
	maxConditionPattern = 2048
)

// condNode is a parsed Apigee condition.
type condNode interface {
	eval(r *http.Request, fs *FlowState) bool
}

type notNode struct{ x condNode }
type andNode struct{ l, r condNode }
type orNode struct{ l, r condNode }

// varNode is a bare variable, true when its value is truthy.
type varNode struct{ name string }

type condOp int

const (
	opEq condOp = iota
	opNe
	opEqFold
	opGt
	opGe
	opLt
	opLe
	opStartsWith
	opMatches
	opJavaRegex
	opMatchesPath
)

type cmpNode struct {
	name   string
	op     condOp
	lit    string
	isNull bool
	match  func(string) bool
}

func (n notNode) eval(r *http.Request, fs *FlowState) bool { return !n.x.eval(r, fs) }
func (n andNode) eval(r *http.Request, fs *FlowState) bool { return n.l.eval(r, fs) && n.r.eval(r, fs) }
func (n orNode) eval(r *http.Request, fs *FlowState) bool  { return n.l.eval(r, fs) || n.r.eval(r, fs) }
func (n varNode) eval(r *http.Request, fs *FlowState) bool { return resolveVarBool(n.name, r, fs) }

func (n cmpNode) eval(r *http.Request, fs *FlowState) bool {
	v := resolveVar(n.name, r, fs)
	switch n.op {
	case opEq:
		if n.isNull {
			return v == ""
		}
		return v == n.lit
	case opNe:
		if n.isNull {
			return v != ""
		}
		return v != n.lit
	case opEqFold:
		if n.isNull {
			return v == ""
		}
		return strings.EqualFold(v, n.lit)
	case opGt, opGe, opLt, opLe:
		return compareOrdered(v, n.op, n.lit)
	case opStartsWith:
		return strings.HasPrefix(v, n.lit)
	case opMatches, opJavaRegex, opMatchesPath:
		return n.match(v)
	}
	return false
}

func compareOrdered(l string, op condOp, r string) bool {
	c := strings.Compare(l, r)
	lf, lerr := strconv.ParseFloat(l, 64)
	rf, rerr := strconv.ParseFloat(r, 64)
	if lerr == nil && rerr == nil {
		switch {
		case lf < rf:
			c = -1
		case lf > rf:
			c = 1
		case lf == rf:
			c = 0
		default:
			return false // NaN
		}
	}
	switch op {
	case opGt:
		return c > 0
	case opGe:
		return c >= 0
	case opLt:
		return c < 0
	case opLe:
		return c <= 0
	}
	return false
}

// evalCondition parses and evaluates expr. A condition that doesn't parse is
// false, never true, including under NOT.
func evalCondition(expr string, r *http.Request, fs *FlowState) bool {
	if strings.TrimSpace(expr) == "" {
		return true
	}
	n, err := parseCondition(expr)
	if err != nil {
		return false
	}
	return n.eval(r, fs)
}

// --- lexer -------------------------------------------------------------------

type condTokKind int

const (
	tokWord condTokKind = iota
	tokString
	tokOp
	tokLParen
	tokRParen
)

type condToken struct {
	kind condTokKind
	text string
}

// symbolOps are checked longest first.
var symbolOps = []string{"==", "!=", ":=", "=|", "~~", "~/", ">=", "<=", "&&", "||", "=", "~", ">", "<", "!"}

func isWordRune(c rune) bool {
	if unicode.IsLetter(c) || unicode.IsDigit(c) {
		return true
	}
	return strings.ContainsRune("._-/*?$+%,", c)
}

func lexCondition(s string) ([]condToken, error) {
	if len(s) > maxConditionLen {
		return nil, fmt.Errorf("condition longer than %d bytes", maxConditionLen)
	}
	var toks []condToken
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
			continue
		case c == '(':
			toks = append(toks, condToken{tokLParen, "("})
			i++
			continue
		case c == ')':
			toks = append(toks, condToken{tokRParen, ")"})
			i++
			continue
		case c == '"' || c == '\'':
			// Only \<quote> is an escape, so regexp backslashes survive.
			var b strings.Builder
			j := i + 1
			closed := false
			for j < len(s) {
				if s[j] == '\\' && j+1 < len(s) && s[j+1] == c {
					b.WriteByte(c)
					j += 2
					continue
				}
				if s[j] == c {
					closed = true
					j++
					break
				}
				b.WriteByte(s[j])
				j++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated string at offset %d", i)
			}
			toks = append(toks, condToken{tokString, b.String()})
			i = j
			continue
		}
		matched := false
		for _, op := range symbolOps {
			if strings.HasPrefix(s[i:], op) {
				toks = append(toks, condToken{tokOp, op})
				i += len(op)
				matched = true
				break
			}
		}
		if matched {
			continue
		}
		j := i
		for j < len(s) {
			r, size := utf8.DecodeRuneInString(s[j:])
			if !isWordRune(r) {
				break
			}
			j += size
		}
		if j == i {
			return nil, fmt.Errorf("unexpected character %q at offset %d", s[i], i)
		}
		toks = append(toks, condToken{tokWord, s[i:j]})
		i = j
	}
	return toks, nil
}

// --- parser ------------------------------------------------------------------

var wordOps = map[string]condOp{
	"equals":                opEq,
	"is":                    opEq,
	"notequals":             opNe,
	"isnot":                 opNe,
	"equalscaseinsensitive": opEqFold,
	"greaterthan":           opGt,
	"greaterthanorequals":   opGe,
	"lesserthan":            opLt,
	"lessthan":              opLt,
	"lesserthanorequals":    opLe,
	"lessthanorequals":      opLe,
	"startswith":            opStartsWith,
	"matches":               opMatches,
	"like":                  opMatches,
	"javaregex":             opJavaRegex,
	"matchespath":           opMatchesPath,
	"likepath":              opMatchesPath,
}

var symOps = map[string]condOp{
	"=": opEq, "==": opEq, "!=": opNe, ":=": opEqFold,
	">": opGt, ">=": opGe, "<": opLt, "<=": opLe,
	"=|": opStartsWith, "~": opMatches, "~~": opJavaRegex, "~/": opMatchesPath,
}

type condParser struct {
	toks  []condToken
	pos   int
	depth int
}

// parseCondition parses an Apigee condition. Unknown operators, unbalanced
// parentheses, leftover tokens and invalid patterns are errors.
func parseCondition(expr string) (condNode, error) {
	toks, err := lexCondition(expr)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("empty condition")
	}
	p := &condParser{toks: toks}
	n, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q after a complete condition", p.toks[p.pos].text)
	}
	return n, nil
}

func (p *condParser) peek() (condToken, bool) {
	if p.pos >= len(p.toks) {
		return condToken{}, false
	}
	return p.toks[p.pos], true
}

func (p *condParser) isConnector(sym, word string) bool {
	t, ok := p.peek()
	if !ok {
		return false
	}
	return (t.kind == tokOp && t.text == sym) || (t.kind == tokWord && strings.EqualFold(t.text, word))
}

func (p *condParser) enter() error {
	p.depth++
	if p.depth > maxConditionDepth {
		return fmt.Errorf("condition nested deeper than %d", maxConditionDepth)
	}
	return nil
}

func (p *condParser) parseOr() (condNode, error) {
	l, err := p.parseAnd()
	if err != nil {
		return nil, err
	}
	for p.isConnector("||", "or") {
		p.pos++
		r, err := p.parseAnd()
		if err != nil {
			return nil, err
		}
		l = orNode{l, r}
	}
	return l, nil
}

func (p *condParser) parseAnd() (condNode, error) {
	l, err := p.parseUnary()
	if err != nil {
		return nil, err
	}
	for p.isConnector("&&", "and") {
		p.pos++
		r, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		l = andNode{l, r}
	}
	return l, nil
}

func (p *condParser) parseUnary() (condNode, error) {
	if err := p.enter(); err != nil {
		return nil, err
	}
	defer func() { p.depth-- }()
	if p.isConnector("!", "not") {
		p.pos++
		x, err := p.parseUnary()
		if err != nil {
			return nil, err
		}
		return notNode{x}, nil
	}
	t, ok := p.peek()
	if !ok {
		return nil, fmt.Errorf("condition ends where an operand is expected")
	}
	if t.kind == tokLParen {
		p.pos++
		x, err := p.parseOr()
		if err != nil {
			return nil, err
		}
		if t, ok := p.peek(); !ok || t.kind != tokRParen {
			return nil, fmt.Errorf("missing closing parenthesis")
		}
		p.pos++
		return x, nil
	}
	return p.parseComparison()
}

func isReservedWord(s string) bool {
	switch strings.ToLower(s) {
	case "and", "or", "not":
		return true
	}
	_, ok := wordOps[strings.ToLower(s)]
	return ok
}

func (p *condParser) parseComparison() (condNode, error) {
	t, _ := p.peek()
	if t.kind != tokWord || isReservedWord(t.text) {
		return nil, fmt.Errorf("expected a variable name, found %q", t.text)
	}
	name := t.text
	if err := checkVariableName(name); err != nil {
		return nil, err
	}
	p.pos++

	opTok, ok := p.peek()
	if !ok {
		return varNode{name}, nil
	}
	var op condOp
	switch {
	case opTok.kind == tokOp:
		o, known := symOps[opTok.text]
		if !known {
			// && || and ! are handled by the callers.
			return varNode{name}, nil
		}
		op = o
	case opTok.kind == tokWord:
		o, known := wordOps[strings.ToLower(opTok.text)]
		if !known {
			if isReservedWord(opTok.text) {
				return varNode{name}, nil
			}
			return nil, fmt.Errorf("unknown operator %q", opTok.text)
		}
		op = o
	default:
		return varNode{name}, nil
	}
	p.pos++

	litTok, ok := p.peek()
	if !ok || (litTok.kind != tokString && litTok.kind != tokWord) || (litTok.kind == tokWord && isReservedWord(litTok.text)) {
		return nil, fmt.Errorf("operator %q has no right-hand value", opTok.text)
	}
	p.pos++
	n := cmpNode{name: name, op: op, lit: litTok.text}
	if litTok.kind == tokWord && strings.EqualFold(litTok.text, "null") {
		if op != opEq && op != opNe && op != opEqFold {
			return nil, fmt.Errorf("operator %q can't compare with null", opTok.text)
		}
		n.isNull = true
	}
	if op != opMatches && op != opMatchesPath && op != opJavaRegex {
		return n, nil
	}
	if len(n.lit) > maxConditionPattern {
		return nil, fmt.Errorf("pattern longer than %d bytes", maxConditionPattern)
	}
	switch op {
	case opMatches:
		pat := []rune(n.lit)
		n.match = func(v string) bool { return globMatchRunes(pat, []rune(v)) }
	case opMatchesPath:
		segs, err := compilePathGlob(n.lit)
		if err != nil {
			return nil, err
		}
		n.match = func(v string) bool { return pathGlobMatch(segs, strings.Split(v, "/")) }
	case opJavaRegex:
		re, err := regexp.Compile("^(?:" + n.lit + ")$")
		if err != nil {
			return nil, fmt.Errorf("invalid pattern %q: %w", n.lit, err)
		}
		n.match = re.MatchString
	}
	return n, nil
}

// checkVariableName rejects request variables the evaluator can't resolve, so
// a condition on them fails closed instead of comparing against "".
func checkVariableName(name string) error {
	lower := strings.ToLower(name)
	if !strings.HasPrefix(lower, "request.") {
		return nil
	}
	switch lower {
	case "request.verb", "request.path", "request.uri", "request.querystring", "request.url.path":
		return nil
	}
	for _, pfx := range []string{"request.header.", "request.queryparam."} {
		if strings.HasPrefix(lower, pfx) && len(lower) > len(pfx) {
			return nil
		}
	}
	return fmt.Errorf("unsupported variable %q", name)
}

// The matchers below use the greedy wildcard algorithm, which backtracks only
// to the most recent star: O(len(input) × len(pattern)) with no recursion,
// unlike the exponential recursive approach.

// globMatchRunes implements Matches/Like: * is any run of characters, ? is one.
func globMatchRunes(p, s []rune) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && (p[pi] == '?' || p[pi] == s[si]):
			pi++
			si++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// compilePathGlob splits a MatchesPath pattern into segments. A ** segment
// matches zero or more path segments, and * matches within one segment. A **
// that isn't a whole segment has no defined meaning, so it is rejected.
func compilePathGlob(p string) ([]string, error) {
	segs := strings.Split(p, "/")
	for _, s := range segs {
		if s != "**" && strings.Contains(s, "**") {
			return nil, fmt.Errorf("MatchesPath pattern %q: ** must be a whole path segment", p)
		}
	}
	return segs, nil
}

func pathGlobMatch(p, s []string) bool {
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == "**":
			star, mark = pi, si
			pi++
		case pi < len(p) && segmentMatch(p[pi], s[si]):
			pi++
			si++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == "**" {
		pi++
	}
	return pi == len(p)
}

// segmentMatch matches one path segment against a pattern where * is any run
// of characters.
func segmentMatch(p, s string) bool {
	if !strings.Contains(p, "*") {
		return p == s
	}
	pi, si, star, mark := 0, 0, -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && p[pi] == s[si]:
			pi++
			si++
		case star >= 0:
			pi = star + 1
			mark++
			si = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// --- variables ---------------------------------------------------------------

func resolveVar(name string, r *http.Request, fs *FlowState) string {
	lower := strings.ToLower(name)
	switch lower {
	case "request.verb":
		return r.Method
	case "request.path", "request.url.path":
		return requestPathsFor(r, fs).path
	case "proxy.pathsuffix":
		return requestPathsFor(r, fs).suffix
	case "proxy.basepath":
		return requestPathsFor(r, fs).basePath
	case "request.uri":
		u := requestPathsFor(r, fs).path
		if r.URL.RawQuery != "" {
			u += "?" + r.URL.RawQuery
		}
		return u
	case "request.querystring":
		return r.URL.RawQuery
	case "client.ip":
		if ip, ok := caddyhttp.GetVar(r.Context(), caddyhttp.ClientIPVarKey).(string); ok && ip != "" {
			return ip
		}
		if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
			return host
		}
		return r.RemoteAddr
	}
	if strings.HasPrefix(lower, "request.header.") {
		return r.Header.Get(name[len("request.header."):])
	}
	if strings.HasPrefix(lower, "request.queryparam.") {
		return r.URL.Query().Get(name[len("request.queryparam."):])
	}
	if fs != nil {
		return fs.GetString(name)
	}
	return ""
}

func resolveVarBool(name string, r *http.Request, fs *FlowState) bool {
	val := resolveVar(name, r, fs)
	switch strings.ToLower(val) {
	case "true", "1", "yes":
		return true
	case "false", "0", "no", "":
		return false
	}
	return val != ""
}

// requestPathsFor returns the paths flow_state recorded, or ones derived from
// the current request when there is no flow_state.
func requestPathsFor(r *http.Request, fs *FlowState) requestPaths {
	if fs != nil && fs.paths != nil {
		return *fs.paths
	}
	return newRequestPaths("", r.URL.Path)
}

// flowValueString renders a flow variable the way Apigee compares it: as a
// string, whatever type the policy stored.
func flowValueString(v interface{}) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case []byte:
		return string(x)
	case bool:
		return strconv.FormatBool(x)
	case int:
		return strconv.Itoa(x)
	case int32:
		return strconv.FormatInt(int64(x), 10)
	case int64:
		return strconv.FormatInt(x, 10)
	case uint64:
		return strconv.FormatUint(x, 10)
	case float32:
		return strconv.FormatFloat(float64(x), 'f', -1, 32)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case json.Number:
		return x.String()
	case fmt.Stringer:
		return x.String()
	}
	b, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprint(v)
	}
	return string(b)
}
