package main

import (
	"context"
	"fmt"
	"io"
	"sort"
	"strings"

	"cloud.google.com/go/storage"
)

// runCheck implements `caddygee-server check`: it reads every fragment in
// CONFIG_BUCKET and reports which ones the running server would serve, and
// why the rest are left out. It changes nothing. It returns 0 when every
// fragment is served, 1 when some aren't, and 2 when the check couldn't run.
func (s *deployServer) runCheck(ctx context.Context, out io.Writer) int {
	if s.bucket == "" {
		fmt.Fprintln(out, "CONFIG_BUCKET is not set")
		return 2
	}
	if s.gcs == nil {
		gcs, err := storage.NewClient(ctx)
		if err != nil {
			fmt.Fprintf(out, "creating the GCS client: %v\n", err)
			return 2
		}
		s.gcs = gcs
	}
	attrs, err := s.listFragmentAttrs(ctx)
	if err != nil {
		fmt.Fprintf(out, "listing gs://%s: %v\n", s.bucket, err)
		return 2
	}
	contents, err := s.readFragments(ctx, attrs)
	if err != nil {
		fmt.Fprintf(out, "reading gs://%s: %v\n", s.bucket, err)
		return 2
	}
	plan := s.planFragments(storedFragments(attrs, contents))
	if _, err := s.mergeLoadable(&plan); err != nil {
		fmt.Fprintf(out, "merging the fragments: %v\n", err)
		return 2
	}

	names := make([]string, 0, len(attrs))
	for _, a := range attrs {
		names = append(names, a.Name)
	}
	sort.Strings(names)
	fmt.Fprintf(out, "Checked %d fragment(s) in gs://%s (nothing was changed).\n\n", len(names), s.bucket)
	for _, name := range names {
		if claims, ok := plan.served[name]; ok {
			var paths []string
			for _, c := range claims.paths {
				paths = append(paths, c.String())
			}
			paths = append(paths, claims.audiences...)
			fmt.Fprintf(out, "SERVED   %s  (%s)\n", name, strings.Join(paths, ", "))
			continue
		}
		fmt.Fprintf(out, "DROPPED  %s  %s\n", name, strings.TrimPrefix(plan.rejected[name], "fragment not allowed: "))
	}
	if len(plan.rejected) > 0 {
		fmt.Fprintf(out, "\n%d fragment(s) would not be served. Fix or delete them before deploying this version.\n", len(plan.rejected))
		return 1
	}
	fmt.Fprintln(out, "\nEvery fragment would be served.")
	return 0
}
