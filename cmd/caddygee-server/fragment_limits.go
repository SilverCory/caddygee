package main

import (
	"encoding/json"
	"strings"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
)

// Every instance checks every stored fragment at cold start and on each sync,
// and validates the merged config on each deploy, so one fragment's size sets
// how long all of that takes. These limits keep a fragment's share small:
// adapting a fragment at the limits takes well under a second.
const (
	maxFragmentBytes     = 1 << 20
	maxFragmentTokens    = 20000
	maxFragmentRoutes    = 200
	maxFragmentUpstreams = 100
)

// checkFragmentSize applies the limits that can be checked before the
// fragment is adapted.
func checkFragmentSize(fragment string) error {
	if len(fragment) > maxFragmentBytes {
		return policyErr("fragment is larger than %d bytes", maxFragmentBytes)
	}
	tokens, err := caddyfile.Tokenize([]byte(fragment), "fragment")
	if err != nil {
		return policyErr("fragment could not be parsed")
	}
	if len(tokens) > maxFragmentTokens {
		return policyErr("fragment has %d tokens; the limit is %d", len(tokens), maxFragmentTokens)
	}
	routes, depth, line, prev := 0, 0, -1, ""
	for _, tok := range tokens {
		lineStart := tok.Line != line || prev == "}"
		line, prev = tok.Line, tok.Text
		if depth == 0 && lineStart && tok.Text == "route" {
			routes++
		}
		switch tok.Text {
		case "{":
			depth++
		case "}":
			depth--
		}
	}
	if routes > maxFragmentRoutes {
		return policyErr("fragment has %d routes; the limit is %d", routes, maxFragmentRoutes)
	}
	return nil
}

// checkUpstreamCount limits the addresses the adapted fragment connects to:
// reverse_proxy upstreams, service_callout targets and verify_jwt JWKS URIs.
func checkUpstreamCount(fragmentJSON []byte) error {
	var cfg any
	if err := json.Unmarshal(fragmentJSON, &cfg); err != nil {
		return policyErr("adapted config is not valid JSON")
	}
	n := 0
	walkHandlerMaps(cfg, func(h map[string]any) {
		switch h["handler"] {
		case "reverse_proxy":
			ups, _ := h["upstreams"].([]any)
			n += len(ups)
		case "service_callout":
			n++
		case "verify_jwt":
			if s, _ := h["jwks_uri"].(string); strings.TrimSpace(s) != "" {
				n++
			}
		}
	})
	if n > maxFragmentUpstreams {
		return policyErr("fragment has %d upstreams; the limit is %d", n, maxFragmentUpstreams)
	}
	return nil
}
