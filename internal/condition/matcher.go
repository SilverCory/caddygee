package condition

import (
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode/utf8"
)

// CaddyMatcher is a Caddy matcher set equivalent to an Apigee condition. A
// request matches when every non-empty field matches.
//
// Unsupported is non-empty when the condition could not be translated
// exactly; the matcher must then not be used.
type CaddyMatcher struct {
	Methods       []string
	NegateMethods bool // when true, emit "not method <Methods...>"
	// Paths and ExcludePaths are Caddy path patterns. Translated conditions
	// never set them, because Caddy's path globs don't follow Apigee's.
	Paths              []string
	ExcludePaths       []string
	PathRegexp         string            // anchored, case-sensitive pattern on the cleaned request path
	NotPathRegexps     []string          // each one must not match
	Headers            map[string]string // header name → exact value
	HeadersPresent     []string
	HeadersAbsent      []string
	HeaderRegexp       map[string]string // header name → anchored regexp
	NegateHeaderRegexp map[string]string // header name → regexp that must not match
	// Expression is a CEL expression for constraints the fields above can't
	// hold, such as OR across variables or query parameters.
	Expression  string
	Unsupported []string
}

// ToCaddyMatcher translates a condition evaluated against the request path,
// with no base path. A nil node returns an empty (match-all) matcher.
func ToCaddyMatcher(node Node) *CaddyMatcher {
	return Translate(node, "")
}

// Translate translates a condition for a proxy whose base path is basePath:
// proxy.pathsuffix comparisons match the path after basePath. Anything that
// can't be translated exactly is reported in Unsupported.
func Translate(node Node, basePath string) *CaddyMatcher {
	m := &CaddyMatcher{}
	if node == nil {
		return m
	}
	t := translator{base: strings.TrimSuffix(basePath, "/")}
	e, err := t.node(node)
	if err != nil {
		m.Unsupported = []string{err.Error()}
		return m
	}
	m.fill(nnf(e, false))
	return m
}

// MatchesPathRegexp returns an anchored RE2 pattern for an Apigee MatchesPath
// glob: "*" matches within one path segment and "**" across segments.
func MatchesPathRegexp(glob string) string {
	return "^" + globPath(glob) + "$"
}

// ---- intermediate form ----

type bexpr interface{}

type bAnd []bexpr

type bOr []bexpr

type bNot struct{ x bexpr }

type atomKind int

const (
	aMethod  atomKind = iota // methods
	aPath                    // re: unanchored pattern on the path
	aHeader                  // field, re (anchored); eq/isEq for exact values
	aPresent                 // field
	aVar                     // ph, op, val: a CEL comparison on a placeholder
)

type atom struct {
	kind    atomKind
	methods []string
	re      string
	field   string
	eq      string
	isEq    bool
	ph      string
	op      string // "==", "startsWith", "matches"
	val     string
}

type translator struct {
	base string
}

func (t translator) node(n Node) (bexpr, error) {
	switch n := n.(type) {
	case BinaryOp:
		l, err := t.node(n.Left)
		if err != nil {
			return nil, err
		}
		r, err := t.node(n.Right)
		if err != nil {
			return nil, err
		}
		if n.Op == "and" {
			return bAnd{l, r}, nil
		}
		return bOr{l, r}, nil
	case UnaryOp:
		x, err := t.node(n.Operand)
		if err != nil {
			return nil, err
		}
		return bNot{x}, nil
	case Comparison:
		return t.comparison(n)
	}
	return nil, fmt.Errorf("unknown condition node %T", n)
}

var (
	queryParamName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	headerName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	methodName     = regexp.MustCompile(`^[A-Z]+$`)
)

func normaliseOp(op string) string {
	switch strings.ToLower(op) {
	case "==":
		return "="
	case "~/", "matchespath":
		return "matchespath"
	case "~", "matches":
		return "matches"
	case "~~", "javaregex":
		return "javaregex"
	case "=|", "startswith":
		return "startswith"
	}
	return strings.ToLower(op)
}

func (t translator) comparison(c Comparison) (bexpr, error) {
	if c.Bare {
		return nil, fmt.Errorf("variable %s used as a boolean is not translatable", c.Left)
	}
	if !utf8.ValidString(c.Right) {
		return nil, fmt.Errorf("value for %s is not valid UTF-8", c.Left)
	}
	op := normaliseOp(c.Op)
	negate := false
	if op == "!=" {
		op, negate = "=", true
	}
	a, err := t.atom(c, op)
	if err != nil {
		return nil, err
	}
	if negate {
		return bNot{a}, nil
	}
	return a, nil
}

func (t translator) atom(c Comparison, op string) (bexpr, error) {
	varName := strings.ToLower(c.Left)
	unsupported := func() error {
		return fmt.Errorf("%s with operator %s is not translatable", c.Left, c.Op)
	}
	switch {
	case varName == "request.verb":
		switch op {
		case "=":
			m := strings.ToUpper(c.Right)
			if !methodName.MatchString(m) {
				return nil, fmt.Errorf("request.verb value %q is not an HTTP method", c.Right)
			}
			return &atom{kind: aMethod, methods: []string{m}}, nil
		case "javaregex":
			if ms := parseRegexMethodList(c.Right); len(ms) > 0 {
				return &atom{kind: aMethod, methods: ms}, nil
			}
		}
		return t.varAtom("http.request.method", c, op)

	case varName == "proxy.pathsuffix" || varName == "request.path":
		prefix := ""
		if varName == "proxy.pathsuffix" && t.base != "" {
			prefix = "(?i:" + regexp.QuoteMeta(t.base) + ")"
		}
		var inner string
		switch op {
		case "=":
			inner = regexp.QuoteMeta(c.Right)
		case "matchespath":
			inner = globPath(c.Right)
		case "matches":
			inner = globMatches(c.Right)
		case "startswith":
			inner = regexp.QuoteMeta(c.Right) + ".*"
		case "javaregex":
			var err error
			if inner, err = javaRegex(c.Right); err != nil {
				return nil, err
			}
		default:
			return nil, unsupported()
		}
		return &atom{kind: aPath, re: prefix + inner}, nil

	case strings.HasPrefix(varName, "request.header."):
		name := c.Left[len("request.header."):]
		if !headerName.MatchString(name) {
			return nil, fmt.Errorf("header name %q is not supported in a flow condition", name)
		}
		field := canonicalHeader(name)
		switch op {
		case "=":
			if strings.EqualFold(c.Right, "null") {
				return bNot{&atom{kind: aPresent, field: field}}, nil
			}
			return &atom{kind: aHeader, field: field, re: "^" + regexp.QuoteMeta(c.Right) + "$", eq: c.Right, isEq: true}, nil
		case "matches":
			return &atom{kind: aHeader, field: field, re: apigeeGlobToRegex(c.Right)}, nil
		case "matchespath":
			return &atom{kind: aHeader, field: field, re: MatchesPathRegexp(c.Right)}, nil
		case "startswith":
			return &atom{kind: aHeader, field: field, re: "^" + regexEscapeLiteral(c.Right)}, nil
		case "javaregex":
			re, err := javaRegex(c.Right)
			if err != nil {
				return nil, err
			}
			return &atom{kind: aHeader, field: field, re: "^" + re + "$"}, nil
		}
		return nil, unsupported()

	case strings.HasPrefix(varName, "request.queryparam."):
		name := c.Left[len("request.queryparam."):]
		if !queryParamName.MatchString(name) {
			return nil, fmt.Errorf("query parameter name %q is not supported in a flow condition", name)
		}
		return t.varAtom("http.request.uri.query."+name, c, op)

	case varName == "environment.name":
		// A matcher can't read flow variables, and the deploy server refuses
		// {env.*} placeholders in fragments.
		return nil, fmt.Errorf("environment.name can't be used in a flow condition; use a step condition or a RouteRule")
	}
	return nil, fmt.Errorf("variable %s is not translatable to a Caddy matcher", c.Left)
}

// varAtom compares a Caddy placeholder in a CEL expression. Placeholders read
// as empty when unset, so null comparisons can't be told apart and are refused.
func (t translator) varAtom(ph string, c Comparison, op string) (bexpr, error) {
	if strings.EqualFold(c.Right, "null") {
		return nil, fmt.Errorf("%s compared with null is not translatable", c.Left)
	}
	switch op {
	case "=":
		return &atom{kind: aVar, ph: ph, op: "==", val: c.Right}, nil
	case "startswith":
		return &atom{kind: aVar, ph: ph, op: "startsWith", val: c.Right}, nil
	case "matches":
		return &atom{kind: aVar, ph: ph, op: "matches", val: apigeeGlobToRegex(c.Right)}, nil
	case "matchespath":
		return &atom{kind: aVar, ph: ph, op: "matches", val: MatchesPathRegexp(c.Right)}, nil
	case "javaregex":
		re, err := javaRegex(c.Right)
		if err != nil {
			return nil, err
		}
		return &atom{kind: aVar, ph: ph, op: "matches", val: "^" + re + "$"}, nil
	}
	return nil, fmt.Errorf("%s with operator %s is not translatable", c.Left, c.Op)
}

// javaRegex returns a group that matches the whole input, as Java's
// String.matches does. A leading ^ and trailing $ are dropped; any other
// anchor is refused, because the group is embedded after the base path.
func javaRegex(re string) (string, error) {
	r := strings.TrimPrefix(re, "^")
	if strings.HasSuffix(r, "$") && !strings.HasSuffix(r, `\$`) {
		r = r[:len(r)-1]
	}
	parsed, err := syntax.Parse(r, syntax.Perl)
	if err != nil {
		return "", fmt.Errorf("regular expression %q is not supported: %v", re, err)
	}
	if hasAnchor(parsed) {
		return "", fmt.Errorf("regular expression %q has anchors inside the pattern, which is not supported", re)
	}
	return "(?:" + r + ")", nil
}

func hasAnchor(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText:
		return true
	}
	for _, s := range re.Sub {
		if hasAnchor(s) {
			return true
		}
	}
	return false
}

// globPath translates a MatchesPath glob to an unanchored pattern.
func globPath(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		switch {
		case strings.HasPrefix(p[i:], "**"):
			b.WriteString(".*")
			i++
		case p[i] == '*':
			b.WriteString("[^/]*")
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	return b.String()
}

// globMatches translates a Matches glob ("*" any characters, "?" one) to an
// unanchored pattern.
func globMatches(p string) string {
	var b strings.Builder
	for _, ch := range p {
		switch ch {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		default:
			b.WriteString(regexp.QuoteMeta(string(ch)))
		}
	}
	return b.String()
}

// nnf pushes negations down to atoms, flattens nested ANDs and ORs, and
// merges ORs of methods or of paths into one atom.
func nnf(e bexpr, neg bool) bexpr {
	switch x := e.(type) {
	case bNot:
		return nnf(x.x, !neg)
	case *atom:
		if neg {
			return bNot{x}
		}
		return x
	case bAnd, bOr:
		var kids []bexpr
		isAnd := false
		if a, ok := x.(bAnd); ok {
			kids, isAnd = a, true
		} else {
			kids = x.(bOr)
		}
		if neg {
			isAnd = !isAnd
		}
		var out []bexpr
		for _, k := range kids {
			nk := nnf(k, neg)
			switch v := nk.(type) {
			case bAnd:
				if isAnd {
					out = append(out, v...)
					continue
				}
			case bOr:
				if !isAnd {
					out = append(out, v...)
					continue
				}
			}
			out = append(out, nk)
		}
		if isAnd {
			return bAnd(out)
		}
		if merged := mergeOr(out); merged != nil {
			return merged
		}
		return bOr(out)
	}
	return e
}

// mergeOr folds an OR of positive method atoms, or of positive path atoms,
// into one atom. It returns nil when the operands are mixed.
func mergeOr(kids []bexpr) bexpr {
	var methods, paths []string
	for _, k := range kids {
		a, ok := k.(*atom)
		if !ok {
			return nil
		}
		switch a.kind {
		case aMethod:
			for _, m := range a.methods {
				methods = appendUnique(methods, m)
			}
		case aPath:
			paths = append(paths, a.re)
		default:
			return nil
		}
	}
	switch {
	case len(paths) == 0:
		return &atom{kind: aMethod, methods: methods}
	case len(methods) == 0:
		return &atom{kind: aPath, re: "(?:" + strings.Join(paths, "|") + ")"}
	}
	return nil
}

// fill sets m from an expression in negation normal form. Conjuncts that
// fit the named-matcher fields go there; the rest become one CEL expression.
func (m *CaddyMatcher) fill(e bexpr) {
	conj, ok := e.(bAnd)
	if !ok {
		conj = bAnd{e}
	}
	var cel []string
	for _, c := range conj {
		if !m.addField(c) {
			cel = append(cel, celOf(c))
		}
	}
	m.Expression = strings.Join(cel, " && ")
}

func (m *CaddyMatcher) addField(c bexpr) bool {
	neg := false
	if n, ok := c.(bNot); ok {
		neg, c = true, n.x
	}
	a, ok := c.(*atom)
	if !ok {
		return false
	}
	switch a.kind {
	case aMethod:
		if !neg {
			if len(m.Methods) > 0 {
				return false
			}
			m.Methods = append([]string(nil), a.methods...)
			return true
		}
		if len(m.Methods) > 0 && !m.NegateMethods {
			return false
		}
		m.NegateMethods = true
		for _, x := range a.methods {
			m.Methods = appendUnique(m.Methods, x)
		}
		return true
	case aPath:
		re := "^" + a.re + "$"
		if neg {
			m.NotPathRegexps = appendUnique(m.NotPathRegexps, re)
			return true
		}
		if m.PathRegexp != "" {
			return false
		}
		m.PathRegexp = re
		return true
	case aHeader:
		if neg {
			if _, dup := m.NegateHeaderRegexp[a.field]; dup {
				return false
			}
			if m.NegateHeaderRegexp == nil {
				m.NegateHeaderRegexp = map[string]string{}
			}
			m.NegateHeaderRegexp[a.field] = a.re
			return true
		}
		_, dupEq := m.Headers[a.field]
		if a.isEq && plainHeaderValue(a.eq) && !dupEq && !contains(m.HeadersPresent, a.field) {
			if m.Headers == nil {
				m.Headers = map[string]string{}
			}
			m.Headers[a.field] = a.eq
			return true
		}
		if _, dup := m.HeaderRegexp[a.field]; dup {
			return false
		}
		if m.HeaderRegexp == nil {
			m.HeaderRegexp = map[string]string{}
		}
		m.HeaderRegexp[a.field] = a.re
		return true
	case aPresent:
		if neg {
			m.HeadersAbsent = appendUnique(m.HeadersAbsent, a.field)
			return true
		}
		if _, dup := m.Headers[a.field]; dup {
			return false
		}
		m.HeadersPresent = appendUnique(m.HeadersPresent, a.field)
		return true
	}
	return false
}

// plainHeaderValue reports whether v can go to Caddy's header matcher, which
// treats "*" as a wildcard and expands placeholders.
func plainHeaderValue(v string) bool {
	if v == "" {
		return false
	}
	for _, r := range v {
		if r < 0x20 || r > 0x7e || strings.ContainsRune("*{}\"\\`", r) {
			return false
		}
	}
	return true
}

func celOf(e bexpr) string {
	switch x := e.(type) {
	case bAnd:
		return "(" + celJoin(x, " && ") + ")"
	case bOr:
		return "(" + celJoin(x, " || ") + ")"
	case bNot:
		return "!" + celOf(x.x)
	case *atom:
		switch x.kind {
		case aMethod:
			q := make([]string, len(x.methods))
			for i, m := range x.methods {
				q[i] = CELString(m)
			}
			return "method(" + strings.Join(q, ", ") + ")"
		case aPath:
			return "path_regexp(" + CELString("^"+x.re+"$") + ")"
		case aHeader:
			return "header_regexp(" + CELString(x.field) + ", " + CELString(x.re) + ")"
		case aPresent:
			return "header({" + CELString(x.field) + ": " + CELString("*") + "})"
		case aVar:
			ph := "{" + x.ph + "}"
			if x.op == "==" {
				return "(" + ph + " == " + CELString(x.val) + ")"
			}
			return ph + "." + x.op + "(" + CELString(x.val) + ")"
		}
	}
	return "false"
}

func celJoin(es []bexpr, sep string) string {
	parts := make([]string, len(es))
	for i, e := range es {
		parts[i] = celOf(e)
	}
	return strings.Join(parts, sep)
}

// CELString quotes s as a CEL string literal. Anything outside a safe set is
// hex-escaped, so the literal holds no quote, backslash, brace or backtick
// that Caddy's placeholder expansion or the Caddyfile lexer would act on.
func CELString(s string) string {
	var b strings.Builder
	b.WriteByte('\'')
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			strings.ContainsRune(" -_./:^$()[]*+?|,=!<>@#%&;~", r):
			b.WriteRune(r)
		case r < 0x80:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r <= 0xFFFF:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteByte('\'')
	return b.String()
}

// MatcherSet returns m as a Caddy JSON matcher set.
func (m *CaddyMatcher) MatcherSet() map[string]any {
	set := map[string]any{}
	var not []map[string]any
	if len(m.Methods) > 0 {
		if m.NegateMethods {
			not = append(not, map[string]any{"method": m.Methods})
		} else {
			set["method"] = m.Methods
		}
	}
	if len(m.Paths) > 0 {
		set["path"] = m.Paths
	}
	for _, p := range m.ExcludePaths {
		not = append(not, map[string]any{"path": []string{p}})
	}
	if m.PathRegexp != "" {
		set["path_regexp"] = map[string]any{"pattern": m.PathRegexp}
	}
	for _, p := range m.NotPathRegexps {
		not = append(not, map[string]any{"path_regexp": map[string]any{"pattern": p}})
	}
	hdr := map[string][]string{}
	for k, v := range m.Headers {
		hdr[k] = []string{v}
	}
	for _, k := range m.HeadersPresent {
		hdr[k] = []string{"*"}
	}
	if len(hdr) > 0 {
		set["header"] = hdr
	}
	for _, k := range m.HeadersAbsent {
		not = append(not, map[string]any{"header": map[string][]string{k: {"*"}}})
	}
	if len(m.HeaderRegexp) > 0 {
		hr := map[string]any{}
		for k, v := range m.HeaderRegexp {
			hr[k] = map[string]any{"pattern": v}
		}
		set["header_regexp"] = hr
	}
	for _, k := range SortedKeys(m.NegateHeaderRegexp) {
		not = append(not, map[string]any{"header_regexp": map[string]any{k: map[string]any{"pattern": m.NegateHeaderRegexp[k]}}})
	}
	if len(not) > 0 {
		set["not"] = not
	}
	if m.Expression != "" {
		set["expression"] = m.Expression
	}
	return set
}

// HasConstraints reports whether m restricts which requests match.
func (m *CaddyMatcher) HasConstraints() bool {
	return len(m.Methods) > 0 || len(m.Paths) > 0 || len(m.ExcludePaths) > 0 ||
		m.PathRegexp != "" || len(m.NotPathRegexps) > 0 ||
		len(m.Headers) > 0 || len(m.HeadersPresent) > 0 || len(m.HeadersAbsent) > 0 ||
		len(m.HeaderRegexp) > 0 || len(m.NegateHeaderRegexp) > 0 || m.Expression != ""
}

// SortedKeys returns the keys of m in order.
func SortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// parseRegexMethodList extracts method names from a regex like "^(GET|POST|OPTIONS)$".
func parseRegexMethodList(pattern string) []string {
	p := strings.TrimPrefix(pattern, "^")
	p = strings.TrimSuffix(p, "$")
	p = strings.TrimPrefix(p, "(")
	p = strings.TrimSuffix(p, ")")
	if p == "" {
		return nil
	}
	var methods []string
	for _, part := range strings.Split(p, "|") {
		m := strings.TrimSpace(part)
		if !methodName.MatchString(m) {
			return nil
		}
		methods = appendUnique(methods, m)
	}
	return methods
}

// canonicalHeader title-cases a header name, e.g. "x-api-key" → "X-Api-Key".
func canonicalHeader(s string) string {
	parts := strings.Split(s, "-")
	for i, p := range parts {
		if len(p) > 0 {
			parts[i] = strings.ToUpper(p[:1]) + strings.ToLower(p[1:])
		}
	}
	return strings.Join(parts, "-")
}

// apigeeGlobToRegex converts an Apigee Matches glob ("*" any characters, "?"
// one character) to an anchored regex.
func apigeeGlobToRegex(pattern string) string {
	return "^" + globMatches(pattern) + "$"
}

// regexEscapeLiteral escapes regex metacharacters in a literal string.
func regexEscapeLiteral(s string) string {
	return regexp.QuoteMeta(s)
}

func appendUnique(slice []string, val string) []string {
	for _, v := range slice {
		if v == val {
			return slice
		}
	}
	return append(slice, val)
}
