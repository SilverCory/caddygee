package main

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"cel.dev/cel-go/cel"
	celast "cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
)

// Matchers are allowlisted like handlers: several of Caddy's matchers read
// the gateway's files (file), its environment (expression with ph()) or
// request state set by other handlers (vars). Only the matchers the
// transpiler emits are allowed.

// checkRouteMatchers checks the matcher sets of route and of every route
// nested in it.
func checkRouteMatchers(i int, route map[string]any) error {
	if err := checkMatchList(i, route["match"]); err != nil {
		return err
	}
	return walkNestedRoutes(route, func(r map[string]any) error {
		return checkMatchList(i, r["match"])
	})
}

func walkNestedRoutes(v any, fn func(map[string]any) error) error {
	switch x := v.(type) {
	case map[string]any:
		for k, c := range x {
			if k == "routes" {
				rs, _ := c.([]any)
				for _, r := range rs {
					if rm, ok := r.(map[string]any); ok {
						if err := fn(rm); err != nil {
							return err
						}
					}
				}
			}
			if err := walkNestedRoutes(c, fn); err != nil {
				return err
			}
		}
	case []any:
		for _, c := range x {
			if err := walkNestedRoutes(c, fn); err != nil {
				return err
			}
		}
	}
	return nil
}

func checkMatchList(i int, v any) error {
	if v == nil {
		return nil
	}
	sets, ok := v.([]any)
	if !ok {
		return policyErr("route %d: malformed matcher list", i)
	}
	for _, s := range sets {
		if err := checkMatcherSet(i, s); err != nil {
			return err
		}
	}
	return nil
}

var (
	matcherMethod     = regexp.MustCompile(`^[A-Z]+$`)
	matcherHeaderName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	matcherQueryName  = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
	matcherRegexpName = regexp.MustCompile(`^[A-Za-z0-9_]*$`)
)

func checkMatcherSet(i int, v any) error {
	set, ok := v.(map[string]any)
	if !ok {
		return policyErr("route %d: malformed matcher set", i)
	}
	for name, val := range set {
		var err error
		switch name {
		case "path", "host":
			err = checkStringList(val, func(s string) bool { return s != "" && noBraces(s) })
		case "method":
			err = checkStringList(val, matcherMethod.MatchString)
		case "header", "query":
			key := matcherHeaderName
			if name == "query" {
				key = matcherQueryName
			}
			err = checkStringListMap(val, key, noBraces)
		case "header_regexp":
			fields, ok := val.(map[string]any)
			if !ok {
				err = errMalformed
			}
			for f, re := range fields {
				if !matcherHeaderName.MatchString(f) {
					err = errMalformed
				} else if e := checkRegexpMatcher(re); e != nil {
					err = e
				}
			}
		case "path_regexp":
			err = checkRegexpMatcher(val)
		case "not":
			subs, ok := val.([]any)
			if !ok {
				err = errMalformed
			}
			for _, s := range subs {
				if e := checkMatcherSet(i, s); e != nil {
					return e
				}
			}
		case "expression":
			expr, _ := val.(string)
			if m, ok := val.(map[string]any); ok {
				expr, _ = m["expr"].(string)
				if n, _ := m["name"].(string); !matcherRegexpName.MatchString(n) || len(m) > 2 {
					err = errMalformed
				}
			}
			if err == nil {
				if e := checkExpression(expr); e != nil {
					return policyErr("route %d: expression matcher: %s", i, e.Error())
				}
			}
		default:
			return policyErr("route %d: matcher %q is not allowed", i, name)
		}
		if err != nil {
			return policyErr("route %d: matcher %q: %v", i, name, err)
		}
	}
	return nil
}

func noBraces(s string) bool { return !strings.ContainsAny(s, "{}") }

func checkStringListMap(v any, key *regexp.Regexp, ok func(string) bool) error {
	m, isMap := v.(map[string]any)
	if !isMap || len(m) == 0 {
		return errMalformed
	}
	for k, vals := range m {
		if !key.MatchString(k) {
			return errMalformed
		}
		if vals == nil {
			continue
		}
		if err := checkStringList(vals, ok); err != nil {
			return err
		}
	}
	return nil
}

func checkRegexpMatcher(v any) error {
	m, ok := v.(map[string]any)
	if !ok {
		return errMalformed
	}
	for k, x := range m {
		s, isStr := x.(string)
		switch {
		case !isStr:
			return errMalformed
		case k == "pattern":
		case k == "name" && matcherRegexpName.MatchString(s):
		default:
			return errMalformed
		}
	}
	return nil
}

// Caddy rewrites {placeholder} in an expression to ph(req, "placeholder")
// before compiling it. These are its expressions, from celmatcher.go.
var (
	celPlaceholder        = regexp.MustCompile(`([^\\]|^){([a-zA-Z][\w.-]+)}`)
	celEscapedPlaceholder = regexp.MustCompile(`\\{([a-zA-Z][\w.-]+)}`)
)

var celParser = sync.OnceValues(func() (*cel.Env, error) {
	return cel.NewEnv(cel.ClearMacros())
})

// checkExpression allows the CEL the transpiler emits: &&, ||, !, the method,
// path_regexp, header_regexp and header matcher functions with literal
// arguments, and comparisons of request placeholders and literals. ph() must
// name an allowed request placeholder as a literal, so nothing can read env.*,
// file.* or system.* values or build a placeholder name.
func checkExpression(expr string) error {
	expanded := celPlaceholder.ReplaceAllString(expr, `${1}ph(req, "${2}")`)
	expanded = celEscapedPlaceholder.ReplaceAllString(expanded, `{${1}}`)
	env, err := celParser()
	if err != nil {
		return fmt.Errorf("CEL parser: %v", err)
	}
	parsed, iss := env.Parse(expanded)
	if iss.Err() != nil {
		return fmt.Errorf("expression could not be parsed")
	}
	return celBool(parsed.NativeRep().Expr())
}

func celBool(e celast.Expr) error {
	switch e.Kind() {
	case celast.LiteralKind:
		if _, ok := e.AsLiteral().(types.Bool); ok {
			return nil
		}
	case celast.CallKind:
		c := e.AsCall()
		args := c.Args()
		if c.IsMemberFunction() {
			switch c.FunctionName() {
			case "startsWith", "endsWith", "contains", "matches":
				if len(args) == 1 {
					return celOperands(c.Target(), args[0])
				}
			}
			return fmt.Errorf("function %s is not allowed", c.FunctionName())
		}
		switch c.FunctionName() {
		case "_&&_", "_||_":
			for _, a := range args {
				if err := celBool(a); err != nil {
					return err
				}
			}
			return nil
		case "!_":
			if len(args) == 1 {
				return celBool(args[0])
			}
		case "_==_", "_!=_":
			return celOperands(args...)
		case "method":
			if celLiterals(args, 1, -1, matcherMethod.MatchString) {
				return nil
			}
		case "path_regexp":
			if celLiterals(args, 1, 2, nil) {
				return nil
			}
		case "header_regexp":
			if celLiterals(args, 2, 3, nil) && celLiterals(args[:len(args)-1], 1, 2, noBraces) {
				return nil
			}
		case "header":
			if len(args) == 1 && celHeaderMap(args[0]) {
				return nil
			}
		default:
			return fmt.Errorf("function %s is not allowed", c.FunctionName())
		}
		return fmt.Errorf("%s has arguments that are not allowed", c.FunctionName())
	}
	return fmt.Errorf("only matcher functions and comparisons of request placeholders with literals are allowed")
}

// celOperands accepts string literals and allowed request placeholders.
func celOperands(es ...celast.Expr) error {
	for _, e := range es {
		if _, ok := celString(e); ok {
			continue
		}
		if err := celPlaceholderRef(e); err != nil {
			return err
		}
	}
	return nil
}

func celString(e celast.Expr) (string, bool) {
	if e.Kind() != celast.LiteralKind {
		return "", false
	}
	s, ok := e.AsLiteral().(types.String)
	return string(s), ok
}

// celLiterals reports whether args are between min and max (-1: no limit)
// string literals, each accepted by ok when it is set.
func celLiterals(args []celast.Expr, min, max int, ok func(string) bool) bool {
	if len(args) < min || (max >= 0 && len(args) > max) {
		return false
	}
	for _, a := range args {
		s, isStr := celString(a)
		if !isStr || (ok != nil && !ok(s)) {
			return false
		}
	}
	return true
}

// celHeaderMap accepts {'Field': 'value'} or {'Field': ['value', ...]}. The
// header matcher expands placeholders in values, so they can't hold braces.
func celHeaderMap(e celast.Expr) bool {
	if e.Kind() != celast.MapKind {
		return false
	}
	for _, en := range e.AsMap().Entries() {
		me := en.AsMapEntry()
		k, ok := celString(me.Key())
		if !ok || me.IsOptional() || !matcherHeaderName.MatchString(k) {
			return false
		}
		v := me.Value()
		if v.Kind() == celast.ListKind {
			if !celLiterals(v.AsList().Elements(), 1, -1, noBraces) {
				return false
			}
		} else if !celLiterals([]celast.Expr{v}, 1, 1, noBraces) {
			return false
		}
	}
	return true
}

// celPlaceholderRef accepts ph(req, '<allowed request placeholder>').
func celPlaceholderRef(e celast.Expr) error {
	if e.Kind() == celast.CallKind {
		c := e.AsCall()
		args := c.Args()
		if !c.IsMemberFunction() && c.FunctionName() == "ph" && len(args) == 2 &&
			args[0].Kind() == celast.IdentKind && args[0].AsIdent() == "req" {
			if name, ok := celString(args[1]); ok {
				if allowedRequestPlaceholder(name) {
					return nil
				}
				return fmt.Errorf("placeholder %q is not allowed", name)
			}
		}
	}
	return fmt.Errorf("only string literals and request placeholders named by a literal can be compared")
}

func allowedRequestPlaceholder(name string) bool {
	switch name {
	case "http.request.method", "http.request.host", "http.request.uri",
		"http.request.uri.path", "http.request.uri.query":
		return true
	}
	if q, ok := strings.CutPrefix(name, "http.request.uri.query."); ok {
		return matcherQueryName.MatchString(q)
	}
	if h, ok := strings.CutPrefix(name, "http.request.header."); ok {
		return matcherHeaderName.MatchString(h)
	}
	return false
}
