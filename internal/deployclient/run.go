package deployclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LocalFragment is a fragment file to deploy, named by its service name.
type LocalFragment struct {
	Name    string
	Content []byte
}

// ReadDir reads every <name>.caddyfile in dir. It fails on any name /deploy
// would reject, so nothing is sent from a directory with a bad file in it.
func ReadDir(dir string) ([]LocalFragment, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []LocalFragment
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".caddyfile") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".caddyfile")
		if !ServiceNameRE.MatchString(name) {
			return nil, fmt.Errorf("%s: service name %q must match %s", e.Name(), name, ServiceNameRE)
		}
		content, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, LocalFragment{Name: name, Content: content})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

type Options struct {
	// ChangedOnly skips fragments identical to the stored copy.
	ChangedOnly bool
	// Prune removes stored fragments that aren't in the local set.
	Prune bool
	// DryRun reports what would change without changing it.
	DryRun bool
}

// Plan is what Run will deploy and remove.
type Plan struct {
	Deploy []LocalFragment
	Remove []string
}

// MakePlan works out what to deploy and remove. It lists the stored fragments
// only when ChangedOnly or Prune needs them.
func MakePlan(ctx context.Context, c *Client, local []LocalFragment, opts Options) (Plan, error) {
	if opts.Prune && len(local) == 0 {
		return Plan{}, errors.New("no fragments to deploy: --prune would remove every stored fragment")
	}
	if !opts.ChangedOnly && !opts.Prune {
		return Plan{Deploy: local}, nil
	}

	stored, err := c.List(ctx)
	if err != nil {
		return Plan{}, fmt.Errorf("listing stored fragments: %w", err)
	}
	storedHash := make(map[string]string, len(stored))
	for _, f := range stored {
		storedHash[f.Name] = f.SHA256
	}

	var p Plan
	localNames := make(map[string]bool, len(local))
	for _, f := range local {
		localNames[f.Name] = true
		if opts.ChangedOnly && storedHash[f.Name] == Hash(f.Content) {
			continue
		}
		p.Deploy = append(p.Deploy, f)
	}
	if opts.Prune {
		for _, f := range stored {
			if !localNames[f.Name] {
				p.Remove = append(p.Remove, f.Name)
			}
		}
		sort.Strings(p.Remove)
	}
	return p, nil
}

// Run carries out the plan, reporting each fragment to out. It carries on
// after a failure and returns an error if any fragment failed.
func Run(ctx context.Context, c *Client, local []LocalFragment, opts Options, out io.Writer) error {
	p, err := MakePlan(ctx, c, local, opts)
	if err != nil {
		return err
	}
	if opts.DryRun {
		for _, f := range p.Deploy {
			fmt.Fprintf(out, "would deploy %s\n", f.Name)
		}
		for _, name := range p.Remove {
			fmt.Fprintf(out, "would remove %s\n", name)
		}
		fmt.Fprintf(out, "%d to deploy, %d to remove, %d unchanged\n",
			len(p.Deploy), len(p.Remove), len(local)-len(p.Deploy))
		return nil
	}

	deployed, removed, failed := 0, 0, 0
	// Deploying before removing keeps a route served if its replacement fails.
	for _, f := range p.Deploy {
		if err := c.Deploy(ctx, f.Name, f.Content); err != nil {
			fmt.Fprintf(out, "FAILED deploy %s: %v\n", f.Name, err)
			failed++
			continue
		}
		fmt.Fprintf(out, "deployed %s\n", f.Name)
		deployed++
	}
	for _, name := range p.Remove {
		err := c.Remove(ctx, name)
		var se *StatusError
		if err != nil && !(errors.As(err, &se) && se.Code == http.StatusNotFound) {
			fmt.Fprintf(out, "FAILED remove %s: %v\n", name, err)
			failed++
			continue
		}
		fmt.Fprintf(out, "removed %s\n", name)
		removed++
	}

	fmt.Fprintf(out, "%d deployed, %d removed, %d unchanged, %d failed\n",
		deployed, removed, len(local)-len(p.Deploy), failed)
	if failed > 0 {
		return fmt.Errorf("%d fragment(s) failed", failed)
	}
	return nil
}
