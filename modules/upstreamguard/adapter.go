package upstreamguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	_ "github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

// AdapterName is the config adapter the gateway runs Caddy with.
const AdapterName = "caddygee"

func init() {
	caddyconfig.RegisterAdapter(AdapterName, adapter{})
}

// adapter is the Caddyfile adapter followed by GuardConfig.
type adapter struct{}

func (adapter) Adapt(body []byte, options map[string]any) ([]byte, []caddyconfig.Warning, error) {
	inner := caddyconfig.GetAdapter("caddyfile")
	if inner == nil {
		return nil, nil, errors.New("caddyfile adapter is not registered")
	}
	out, warnings, err := inner.Adapt(body, options)
	if err != nil {
		return nil, warnings, err
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	var cfg map[string]any
	if err := dec.Decode(&cfg); err != nil {
		return nil, warnings, err
	}
	if err := GuardConfig(cfg); err != nil {
		return nil, warnings, err
	}
	if options["pretty"] == "true" {
		out, err = json.MarshalIndent(cfg, "", "\t")
	} else {
		out, err = json.Marshal(cfg)
	}
	return out, warnings, err
}

// GuardConfig sets every reverse_proxy transport in cfg to GuardedTransport,
// except the gateway's own /deploy route, which proxies to the deploy server
// on loopback. Tenant fragments are always nested in their owner's route, so
// a top-level route can't be theirs.
func GuardConfig(cfg map[string]any) error {
	exempt := map[uintptr]bool{}
	apps, _ := cfg["apps"].(map[string]any)
	httpApp, _ := apps["http"].(map[string]any)
	servers, _ := httpApp["servers"].(map[string]any)
	for _, s := range servers {
		srv, _ := s.(map[string]any)
		routes, _ := srv["routes"].([]any)
		for _, r := range routes {
			if route, ok := r.(map[string]any); ok && isDeployRoute(route) {
				exempt[reflect.ValueOf(route).Pointer()] = true
			}
		}
	}
	return guardWalk(cfg, exempt)
}

var deployMatch = []any{map[string]any{"path": []any{"/deploy"}}}

func isDeployRoute(route map[string]any) bool {
	return reflect.DeepEqual(route["match"], deployMatch)
}

func guardWalk(v any, exempt map[uintptr]bool) error {
	switch x := v.(type) {
	case map[string]any:
		if exempt[reflect.ValueOf(x).Pointer()] {
			return nil
		}
		if x["handler"] == "reverse_proxy" {
			if err := guardProxy(x); err != nil {
				return err
			}
		}
		for _, c := range x {
			if err := guardWalk(c, exempt); err != nil {
				return err
			}
		}
	case []any:
		for _, c := range x {
			if err := guardWalk(c, exempt); err != nil {
				return err
			}
		}
	}
	return nil
}

func guardProxy(h map[string]any) error {
	t, present := h["transport"]
	if !present || t == nil {
		h["transport"] = map[string]any{"protocol": TransportName}
		return nil
	}
	tm, ok := t.(map[string]any)
	if !ok {
		return errors.New("reverse_proxy: malformed transport")
	}
	switch tm["protocol"] {
	case "http", TransportName:
		tm["protocol"] = TransportName
		return nil
	}
	return fmt.Errorf("reverse_proxy: transport %v is not allowed", tm["protocol"])
}
