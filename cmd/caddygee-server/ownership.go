package main

import (
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"time"

	"cloud.google.com/go/storage"

	"caddygee/modules/apigeecompat"
)

// Every fragment shares the gateway's one site block, so path ownership is
// what keeps tenants apart. A project owns the path prefixes and audiences it
// was first to claim, unless CADDYGEE_PATH_OWNERS assigns them. When each
// claim was made is recorded in its fragment object's metadata, because GCS
// resets timeCreated whenever an object is overwritten (SRV-15). Each served
// fragment is wrapped in a handle block matching only its prefixes, so its
// routes can't run for, or fall through to, another tenant's requests.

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

// claimPrefixPattern is the only form a claimed prefix may take: segments of
// unreserved ASCII characters. Caddy's path matcher treats ?, [, ], \ and %
// as glob or escape syntax, so a pattern using them matches paths its literal
// prefix doesn't cover (SRV-12). Non-ASCII is refused so Unicode case folding
// can't make two different-looking prefixes the same.
var claimPrefixPattern = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)

// claimOf turns a route path pattern into a claim. Paths are compared in
// lower case, as Caddy's path matcher is case-insensitive. It reports false
// unless the pattern is a fixed prefix (claimPrefixPattern, no . or ..
// segments) followed by nothing, "/", "/*" or "*", so that the claim covers
// exactly what Caddy matches.
func claimOf(p string) (pathClaim, bool) {
	c := pathClaim{prefix: p}
	switch {
	case strings.HasSuffix(p, "/*"):
		c.prefix = strings.TrimSuffix(p, "/*")
	case strings.HasSuffix(p, "*"):
		c.prefix, c.wild = strings.TrimSuffix(p, "*"), true
	case strings.HasSuffix(p, "/"):
		c.prefix = strings.TrimSuffix(p, "/")
	}
	if !claimPrefixPattern.MatchString(c.prefix) {
		return pathClaim{}, false
	}
	for _, seg := range strings.Split(c.prefix, "/") {
		if seg == "." || seg == ".." {
			return pathClaim{}, false
		}
	}
	c.prefix = strings.ToLower(c.prefix)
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

// key names the claim in claimsMetadataKey: the path claim as String prints
// it, or the audience origin.
func (o pathOwner) key() string {
	if o.audience != "" {
		return o.audience
	}
	return o.claim.String()
}

// owners lists a fragment's claims as pathOwners for project.
func (c fragmentClaims) owners(project string) []pathOwner {
	var out []pathOwner
	for _, p := range c.paths {
		out = append(out, pathOwner{project: project, claim: p})
	}
	for _, a := range c.audiences {
		out = append(out, pathOwner{project: project, audience: a})
	}
	return out
}

// claimsMetadataKey is the custom metadata key on a fragment object holding
// when its project first claimed each of the fragment's paths and audiences,
// as a JSON object of claim key → Unix nanoseconds. The deploy server sets it
// on every write, carrying each claim's time forward from the project's
// stored fragments, so a redeploy keeps the claim's age and a new claim is
// always the newest.
const claimsMetadataKey = "caddygee-claimed-at"

// maxClaimsMetadata keeps claimsMetadataKey inside GCS's 8 KiB limit on an
// object's custom metadata.
const maxClaimsMetadata = 7 << 10

func encodeClaimTimes(m map[string]time.Time) string {
	raw := make(map[string]int64, len(m))
	for k, t := range m {
		raw[k] = t.UnixNano()
	}
	b, _ := json.Marshal(raw)
	return string(b)
}

func decodeClaimTimes(s string) (map[string]time.Time, error) {
	var raw map[string]int64
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return nil, err
	}
	out := make(map[string]time.Time, len(raw))
	for k, n := range raw {
		out[k] = time.Unix(0, n)
	}
	return out, nil
}

// checkClaimsSize refuses a fragment whose claims can't be recorded.
func checkClaimsSize(claims fragmentClaims) error {
	m := map[string]time.Time{}
	for _, o := range claims.owners("") {
		m[o.key()] = time.Unix(0, 1<<62)
	}
	if n := len(encodeClaimTimes(m)); n > maxClaimsMetadata {
		return policyErr("fragment routes too many paths to record their ownership (%d bytes, limit %d); split it into several services", n, maxClaimsMetadata)
	}
	return nil
}

// storedFragment is a fragment and the object it is stored in.
type storedFragment struct {
	name    string // project/service.caddyfile
	content string
	created time.Time            // the object's timeCreated, which GCS resets on every overwrite
	claimed map[string]time.Time // from claimsMetadataKey; nil for objects written before it existed
}

func (f storedFragment) project() string {
	p, _, _ := strings.Cut(f.name, "/")
	return p
}

// claimTime is when f's project claimed key. Objects written before claims
// were recorded fall back to their timeCreated, the order earlier releases
// used, so upgrading doesn't change which fragment serves a path.
func (f storedFragment) claimTime(key string) time.Time {
	if t, ok := f.claimed[key]; ok {
		return t
	}
	return f.created
}

// latest is the newest time f records.
func (f storedFragment) latest() time.Time {
	t := f.created
	for _, c := range f.claimed {
		if c.After(t) {
			t = c
		}
	}
	return t
}

// claimTimes dates each of claims for a fragment project is about to store.
// A claim the project already makes in a stored fragment that passes the
// policy keeps its earliest time there; any other claim is dated after
// everything stored, so it is the newest claim in the bucket even if this
// instance's clock is behind GCS's or another instance's.
func (s *deployServer) claimTimes(project string, claims fragmentClaims, stored []storedFragment, now time.Time) map[string]time.Time {
	newest := now
	for _, f := range stored {
		if t := f.latest(); !t.Before(newest) {
			newest = t.Add(time.Microsecond)
		}
	}
	out := map[string]time.Time{}
	for _, o := range claims.owners(project) {
		out[o.key()] = newest
	}
	for _, f := range stored {
		if f.project() != project {
			continue
		}
		fc, err := s.checkFragment(f.content)
		if err != nil {
			continue
		}
		for _, o := range fc.owners(project) {
			if t, ok := out[o.key()]; ok && f.claimTime(o.key()).Before(t) {
				out[o.key()] = f.claimTime(o.key())
			}
		}
	}
	return out
}

// fragmentPlan is the outcome of checking a set of fragments together.
type fragmentPlan struct {
	served   map[string]fragmentClaims // object name → the prefixes and audiences it owns
	rejected map[string]string         // object name → why it isn't served
	order    []storedFragment          // fragments by their oldest claim
}

// planFragments checks every fragment against the policy and path ownership.
// Each path or audience belongs to the project with the oldest claim on it
// (claimTime; ties go to the object name), and a fragment is served only if
// its project owns everything it claims. A claim stays its project's while
// another of the fragment's claims loses, so a conflict never frees paths
// for a third project.
func (s *deployServer) planFragments(frags []storedFragment) fragmentPlan {
	plan := fragmentPlan{served: map[string]fragmentClaims{}, rejected: map[string]string{}}
	type entry struct {
		frag  int
		owner pathOwner
		at    time.Time
	}
	var entries []entry
	oldest := make([]time.Time, len(frags))
	for i, f := range frags {
		oldest[i] = f.created
		claims, err := s.checkFragment(f.content)
		if err != nil {
			plan.rejected[f.name] = err.Error()
			continue
		}
		owners := claims.owners(f.project())
		if reason := s.assignedConflict(owners); reason != "" {
			plan.rejected[f.name] = reason
			continue
		}
		plan.served[f.name] = claims
		for _, o := range owners {
			at := f.claimTime(o.key())
			entries = append(entries, entry{i, o, at})
			if at.Before(oldest[i]) {
				oldest[i] = at
			}
		}
	}
	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		if !a.at.Equal(b.at) {
			return a.at.Before(b.at)
		}
		if frags[a.frag].name != frags[b.frag].name {
			return frags[a.frag].name < frags[b.frag].name
		}
		return a.owner.key() < b.owner.key()
	})
	var taken []pathOwner
	for _, e := range entries {
		if reason := takenConflict(e.owner, taken); reason != "" {
			name := frags[e.frag].name
			if _, ok := plan.served[name]; ok {
				delete(plan.served, name)
				plan.rejected[name] = reason
			}
			continue
		}
		taken = append(taken, e.owner)
	}

	idx := make([]int, len(frags))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool {
		a, b := idx[i], idx[j]
		if !oldest[a].Equal(oldest[b]) {
			return oldest[a].Before(oldest[b])
		}
		return frags[a].name < frags[b].name
	})
	for _, i := range idx {
		plan.order = append(plan.order, frags[i])
	}
	return plan
}

// assignedConflict checks claims against CADDYGEE_PATH_OWNERS.
func (s *deployServer) assignedConflict(claims []pathOwner) string {
	for _, c := range claims {
		for _, o := range s.pathOwners {
			if c.audience == "" && o.conflicts(c.project, c.claim) {
				return fmt.Sprintf("fragment not allowed: path %s is assigned to another project", c.claim)
			}
			if c.audience != "" && o.conflictsAudience(c.project, c.audience) {
				return fmt.Sprintf("fragment not allowed: ID token audience %s is assigned to another project", c.audience)
			}
		}
	}
	return ""
}

// takenConflict checks a claim against older claims of other projects.
func takenConflict(c pathOwner, taken []pathOwner) string {
	for _, o := range taken {
		if c.audience == "" && o.conflicts(c.project, c.claim) {
			return fmt.Sprintf("fragment not allowed: path %s overlaps %s, which another project already routes", c.claim, o.claim)
		}
		if c.audience != "" && o.conflictsAudience(c.project, c.audience) {
			return fmt.Sprintf("fragment not allowed: ID token audience %s is already used by another project", c.audience)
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

// storedFragments pairs fragment contents with their objects' creation times
// and recorded claim times.
func storedFragments(attrs []*storage.ObjectAttrs, contents map[string]string) []storedFragment {
	var out []storedFragment
	for _, a := range attrs {
		c, ok := contents[a.Name]
		if !ok {
			continue
		}
		f := storedFragment{name: a.Name, content: c, created: a.Created}
		if raw, ok := a.Metadata[claimsMetadataKey]; ok {
			claimed, err := decodeClaimTimes(raw)
			if err != nil {
				log.Printf("WARNING: %s has unreadable %s metadata; dating its claims from the object's creation time: %v", a.Name, claimsMetadataKey, err)
			}
			f.claimed = claimed
		}
		out = append(out, f)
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
