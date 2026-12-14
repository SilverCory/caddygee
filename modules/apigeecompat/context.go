// Package apigeecompat provides custom Caddy HTTP middleware modules that
// replicate Apigee's "Flow Variables" execution model.
//
// Use a blank import to register all modules:
//
//	import _ "caddygee/modules/apigeecompat"
package apigeecompat

import (
	"context"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// contextKey is an unexported type for context keys in this package.
// Using a distinct type prevents collisions with keys from other packages.
type contextKey string

const flowStateKey contextKey = "apigee_flow_state"

// FlowState is a concurrency-safe map of Apigee flow variables.
// All custom modules read and write variables through this struct.
type FlowState struct {
	mu   sync.RWMutex
	vars map[string]interface{}
	// paths is set once by flow_state before the state is shared, and is
	// read-only, so no policy or client value can overwrite the path variables.
	paths *requestPaths
}

// requestPaths are Apigee's path variables, fixed when the request arrives.
type requestPaths struct {
	basePath string // proxy.basepath
	path     string // request.path: the cleaned request path, base path included
	suffix   string // proxy.pathsuffix: path with the base path removed
}

// newRequestPaths cleans reqPath (merging slashes and resolving . and ..), so
// conditions see the path Caddy's matchers and most backends see.
func newRequestPaths(basePath, reqPath string) requestPaths {
	p := cleanRequestPath(reqPath)
	rp := requestPaths{basePath: basePath, path: p, suffix: p}
	if basePath == "" {
		return rp
	}
	// Caddy's path matcher selected this route case-insensitively.
	if len(p) >= len(basePath) && strings.EqualFold(p[:len(basePath)], basePath) &&
		(len(p) == len(basePath) || p[len(basePath)] == '/') {
		rp.suffix = p[len(basePath):]
	}
	return rp
}

func cleanRequestPath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return caddyhttp.CleanPath(p, true)
}

// Get retrieves a flow variable by name. Returns nil if not found.
func (s *FlowState) Get(key string) interface{} {
	if s.paths != nil {
		switch key {
		case "proxy.basepath":
			return s.paths.basePath
		case "request.path":
			return s.paths.path
		case "proxy.pathsuffix":
			return s.paths.suffix
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.vars[key]
}

// GetString retrieves a flow variable as a string. Booleans, numbers and
// JSON values are formatted, since Apigee compares every variable as a string.
func (s *FlowState) GetString(key string) string {
	return flowValueString(s.Get(key))
}

// Set stores a flow variable by name.
func (s *FlowState) Set(key string, value interface{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vars[key] = value
}

// GetFlowState retrieves the FlowState from a request context.
// Returns nil, false if not present (flow_state middleware was not in the chain).
func GetFlowState(ctx context.Context) (*FlowState, bool) {
	fs, ok := ctx.Value(flowStateKey).(*FlowState)
	return fs, ok
}
