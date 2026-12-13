package main

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"cloud.google.com/go/storage"

	"caddygee/modules/apigeecompat"
)

// Every fragment shares the gateway's one site block, so path ownership is
// what keeps tenants apart. A project owns the path prefixes it was first to
// route, unless CADDYGEE_PATH_OWNERS assigns them. Each served fragment is
// wrapped in a handle block matching only its prefixes, so its routes can't
// run for, or fall through to, another tenant's requests.

// ownerMatcherPrefix names the server-generated matchers. Fragments can't use it.
const ownerMatcherPrefix = "caddygee_owner_"

// notFoundObject is a pseudo fragment, sorted last, that answers requests no
// tenant owns.
const notFoundObject = "~caddygee-not-found.caddyfile"

// pathClaim is a path a route matches. Without wild it covers prefix and
// everything under prefix/; with wild (a pattern like /orders*) it covers
// every path that starts with prefix.
type pathClaim struct {
	prefix string
	wild   bool
}

// claimOf turns a route path pattern into a claim. Paths are compared in
// lower case, as Caddy's path matcher is case-insensitive. It reports false
// for patterns with no fixed prefix or with a wildcard before the end.
func claimOf(p string) (pathClaim, bool) {
	if !strings.HasPrefix(p, "/") {
		return pathClaim{}, false
	}
	p = strings.ToLower(p)
	c := pathClaim{prefix: p}
	switch {
	case strings.HasSuffix(p, "/*"):
		c.prefix = strings.TrimSuffix(p, "/*")
	case strings.HasSuffix(p, "*"):
		c.prefix, c.wild = strings.TrimSuffix(p, "*"), true
	}
	if !c.wild {
		c.prefix = strings.TrimRight(c.prefix, "/")
	}
	if strings.Contains(c.prefix, "*") || strings.Trim(c.prefix, "/") == "" {
		return pathClaim{}, false
	}
	return c, true
}

// overlaps reports whether some path is covered by both claims.
func (c pathClaim) overlaps(o pathClaim) bool {
	return c.covers(o.prefix) || o.covers(c.prefix)
}

// covers reports whether c covers p or anything under it.
func (c pathClaim) covers(p string) bool {
	if c.wild {
		return strings.HasPrefix(p, c.prefix)
	}
	return p == c.prefix || strings.HasPrefix(p, c.prefix+"/")
}

func (c pathClaim) String() string {
	if c.wild {
		return c.prefix + "*"
	}
	return c.prefix
}

// matchers are the Caddy path patterns covering the claim.
func (c pathClaim) matchers() []string {
	if c.wild {
		return []string{c.prefix + "*"}
	}
	return []string{c.prefix, c.prefix + "/*"}
}

func uniqueClaims(cs []pathClaim) []pathClaim {
	seen := map[pathClaim]bool{}
	var out []pathClaim
	for _, c := range cs {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].String() < out[j].String() })
	return out
}

// pathOwner assigns a path prefix, or an ID token audience, to a project
// (CADDYGEE_PATH_OWNERS).
type pathOwner struct {
	project  string
	claim    pathClaim // set for a path prefix
	audience string    // set for an audience, as returned by AudienceOrigin
}

func (o pathOwner) conflicts(project string, c pathClaim) bool {
	return o.audience == "" && o.project != project && o.claim.overlaps(c)
}

func (o pathOwner) conflictsAudience(project, audience string) bool {
	return o.audience != "" && o.project != project && o.audience == audience
}

// parsePathOwners parses "project=/prefix,project=https://service-url". Each
// path prefix and audience may only be assigned to one project.
func parsePathOwners(raw string) ([]pathOwner, error) {
	var out []pathOwner
	for _, entry := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		project, value, ok := strings.Cut(entry, "=")
		if !ok || project == "" {
			return nil, fmt.Errorf("CADDYGEE_PATH_OWNERS entry %q must be project=/prefix or project=https://audience", entry)
		}
		if strings.HasPrefix(value, "http://") || strings.HasPrefix(value, "https://") {
			aud, err := apigeecompat.AudienceOrigin(value)
			if err != nil {
				return nil, fmt.Errorf("CADDYGEE_PATH_OWNERS entry %q: %v", entry, err)
			}
			for _, o := range out {
				if o.conflictsAudience(project, aud) {
					return nil, fmt.Errorf("CADDYGEE_PATH_OWNERS assigns audience %s to two projects", aud)
				}
			}
			out = append(out, pathOwner{project: project, audience: aud})
			continue
		}
		c, ok := claimOf(value)
		if !ok || strings.ContainsAny(value, "{}") {
			return nil, fmt.Errorf("CADDYGEE_PATH_OWNERS entry %q: %q is not a fixed path prefix", entry, value)
		}
		for _, o := range out {
			if o.conflicts(project, c) {
				return nil, fmt.Errorf("CADDYGEE_PATH_OWNERS assigns overlapping prefixes %s and %s to different projects", o.claim, c)
			}
		}
		out = append(out, pathOwner{project: project, claim: c})
	}
	return out, nil
}

// storedFragment is a fragment and the object it is stored in.
type storedFragment struct {
	name    string // project/service.caddyfile
	content string
	created time.Time
}

func (f storedFragment) project() string {
	p, _, _ := strings.Cut(f.name, "/")
	return p
}

// fragmentPlan is the outcome of checking a set of fragments together.
type fragmentPlan struct {
	served   map[string]fragmentClaims // object name → the prefixes and audiences it owns
	rejected map[string]string         // object name → why it isn't served
	order    []storedFragment          // fragments in the order they were considered
}

// planFragments checks every fragment against the policy and path ownership.
// Fragments are considered oldest first, so an existing owner keeps its
// prefixes when another project later deploys an overlapping one.
func (s *deployServer) planFragments(frags []storedFragment) fragmentPlan {
	sort.SliceStable(frags, func(i, j int) bool {
		if !frags[i].created.Equal(frags[j].created) {
			return frags[i].created.Before(frags[j].created)
		}
		return frags[i].name < frags[j].name
	})
	plan := fragmentPlan{served: map[string]fragmentClaims{}, rejected: map[string]string{}, order: frags}
	var taken []pathOwner
	for _, f := range frags {
		claims, err := s.checkFragment(f.content)
		if err != nil {
			plan.rejected[f.name] = err.Error()
			continue
		}
		if reason := s.ownershipConflict(f.project(), claims, taken); reason != "" {
			plan.rejected[f.name] = reason
			continue
		}
		for _, c := range claims.paths {
			taken = append(taken, pathOwner{project: f.project(), claim: c})
		}
		for _, a := range claims.audiences {
			taken = append(taken, pathOwner{project: f.project(), audience: a})
		}
		plan.served[f.name] = claims
	}
	return plan
}

func (s *deployServer) ownershipConflict(project string, claims fragmentClaims, taken []pathOwner) string {
	for _, c := range claims.paths {
		for _, o := range s.pathOwners {
			if o.conflicts(project, c) {
				return fmt.Sprintf("fragment not allowed: path %s is assigned to another project", c)
			}
		}
		for _, o := range taken {
			if o.conflicts(project, c) {
				return fmt.Sprintf("fragment not allowed: path %s overlaps %s, which another project already routes", c, o.claim)
			}
		}
	}
	for _, a := range claims.audiences {
		for _, o := range s.pathOwners {
			if o.conflictsAudience(project, a) {
				return fmt.Sprintf("fragment not allowed: ID token audience %s is assigned to another project", a)
			}
		}
		for _, o := range taken {
			if o.conflictsAudience(project, a) {
				return fmt.Sprintf("fragment not allowed: ID token audience %s is already used by another project", a)
			}
		}
	}
	return ""
}

// servedFragments returns the plan's fragments, each wrapped in a handle
// block for its own prefixes, plus the not-found handler.
func (p fragmentPlan) servedFragments() map[string]string {
	out := map[string]string{}
	var names []string
	for name := range p.served {
		names = append(names, name)
	}
	sort.Strings(names)
	content := map[string]string{}
	for _, f := range p.order {
		content[f.name] = f.content
	}
	for i, name := range names {
		project, _, _ := strings.Cut(name, "/")
		out[name] = wrapFragment(fmt.Sprintf("%s%d", ownerMatcherPrefix, i), project, p.served[name].paths, content[name])
	}
	out[notFoundObject] = "\thandle {\n\t\trespond 404\n\t}"
	return out
}

// wrapFragment confines a fragment to its prefixes. Handle blocks are
// mutually exclusive, so a request routed into the fragment never reaches
// another tenant's routes, and one its routes don't answer gets a 404. It also
// sets apigeecompat.TenantVar, which modules use to scope their data, before
// the fragment runs.
func wrapFragment(matcher, project string, claims []pathClaim, fragment string) string {
	var paths []string
	for _, c := range claims {
		paths = append(paths, c.matchers()...)
	}
	return fmt.Sprintf("\t@%s path %s\n\thandle @%s {\n\t\tvars %s %s\n%s\n\t\trespond 404\n\t}",
		matcher, strings.Join(paths, " "), matcher, apigeecompat.TenantVar, project, fragment)
}

// mergeLoadable merges the plan's served fragments and checks Caddy can load
// the result. Otherwise it serves fragments oldest first, moving each one that
// stops the config loading into plan.rejected. A fragment stored before an
// upgrade made a module stricter then can't stop new instances starting or
// every deploy passing (SRV-06). It keeps its paths, so another project can't
// take them while it's broken.
func (s *deployServer) mergeLoadable(plan *fragmentPlan) (string, error) {
	merged, err := mergeFragmentMap(plan.servedFragments(), s.mergeOptions())
	if err != nil {
		return "", err
	}
	if err := s.validateCaddyfile(merged); err == nil {
		return merged, nil
	}
	candidates := plan.served
	plan.served = map[string]fragmentClaims{}
	for _, f := range plan.order {
		claims, ok := candidates[f.name]
		if !ok {
			continue
		}
		plan.served[f.name] = claims
		trial, err := mergeFragmentMap(plan.servedFragments(), s.mergeOptions())
		if err == nil {
			err = s.validateCaddyfile(trial)
		}
		if err != nil {
			delete(plan.served, f.name)
			plan.rejected[f.name] = "fragment not allowed: Caddy can't load it: " + lastLine(err.Error())
		}
	}
	merged, err = mergeFragmentMap(plan.servedFragments(), s.mergeOptions())
	if err != nil {
		return "", err
	}
	if err := s.validateCaddyfile(merged); err != nil {
		return "", fmt.Errorf("the config without the failing fragments still doesn't load: %w", err)
	}
	return merged, nil
}

// lastLine keeps the end of caddy's output, which holds the error.
func lastLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndexByte(s, '\n'); i >= 0 {
		s = s[i+1:]
	}
	if len(s) > 300 {
		s = s[len(s)-300:]
	}
	return s
}

// storedFragments pairs fragment contents with their objects' creation times.
func storedFragments(attrs []*storage.ObjectAttrs, contents map[string]string) []storedFragment {
	var out []storedFragment
	for _, a := range attrs {
		if c, ok := contents[a.Name]; ok {
			out = append(out, storedFragment{name: a.Name, content: c, created: a.Created})
		}
	}
	return out
}

// logRejected reports stored fragments the plan leaves out.
func (p fragmentPlan) logRejected(logf func(string, ...any)) {
	var names []string
	for name := range p.rejected {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		logf("WARNING: not serving stored fragment %s: %s", name, p.rejected[name])
	}
}
