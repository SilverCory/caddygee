// Package basepath checks the base paths an API product grants access to.
package basepath

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrRoot means the base path is empty or "/". verify_api_key matches a
// product's base paths exactly against the proxy's, and the gateway refuses
// routes at "/", so such a product would cover nothing.
var ErrRoot = errors.New("an empty or / base path covers no proxy")

// pattern is the transpiler's base path syntax, minus the root path.
var pattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+/?$`)

// Check reports whether bp names a real proxy base path, such as /orders.
func Check(bp string) error {
	if strings.Trim(strings.TrimSpace(bp), "/") == "" {
		return ErrRoot
	}
	if !pattern.MatchString(bp) {
		return fmt.Errorf("base path %q may only contain letters, digits and ._~- in each segment", bp)
	}
	for _, seg := range strings.Split(bp, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("base path %q has a . or .. segment", bp)
		}
	}
	return nil
}

// CheckProduct checks a product's base paths. A product that isn't project-wide
// needs at least one, and all must be real. A project-wide product covers its
// project's routes anyway, so an empty or / entry is tolerated there.
func CheckProduct(basePaths []string, projectWide bool) error {
	if len(basePaths) == 0 && !projectWide {
		return errors.New("base_paths is required unless project_wide is set")
	}
	for _, bp := range basePaths {
		if err := Check(bp); err != nil {
			if errors.Is(err, ErrRoot) && projectWide {
				continue
			}
			if errors.Is(err, ErrRoot) {
				return fmt.Errorf("base path %q covers no proxy; list the proxy's base path, or set project_wide to cover every route of the project", bp)
			}
			return err
		}
	}
	return nil
}
