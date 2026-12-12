package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"cloud.google.com/go/firestore"
	"google.golang.org/api/iterator"
)

// runMigrate implements `caddygee-server migrate [--mapping FILE] [--apply]`.
//
// API products, apps and KVM maps are scoped to the project whose routes use
// them, and the gateway rejects data with no project. migrate lists what still
// needs one. With a mapping file, it says what it would change; with --apply,
// it changes it. The mapping file has one entry per line:
//
//	product <product-id> <project>
//	kvm <map-name> <project>
//
// An app gets the project of its products when they all belong to one. A KVM
// map is copied to kvm/<project>__<map-name>; the original is left in place.
// It returns 0 when nothing is left to migrate, 1 when something is, and 2
// when it couldn't run.
func runMigrate(ctx context.Context, args []string, out io.Writer) int {
	fl := flag.NewFlagSet("migrate", flag.ContinueOnError)
	fl.SetOutput(out)
	mappingPath := fl.String("mapping", "", "file of `product <id> <project>` and `kvm <map> <project>` lines")
	apply := fl.Bool("apply", false, "write the changes; without it nothing is changed")
	if err := fl.Parse(args); err != nil {
		return 2
	}
	mapping, err := readMigrationMapping(*mappingPath)
	if err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	project, database := resolveFirestoreProject(ctx)
	if project == "" {
		fmt.Fprintln(out, "set FIRESTORE_PROJECT_ID to the gateway's Firestore project")
		return 2
	}
	if database == "" {
		database = firestore.DefaultDatabaseID
	}
	fs, err := firestore.NewClientWithDatabase(ctx, project, database)
	if err != nil {
		fmt.Fprintf(out, "creating the Firestore client: %v\n", err)
		return 2
	}
	defer fs.Close()
	m := &migration{fs: fs, mapping: mapping, apply: *apply, out: out}
	if err := m.run(ctx); err != nil {
		fmt.Fprintln(out, err)
		return 2
	}
	return m.result()
}

type migrationMapping struct {
	products map[string]string // product ID → project
	kvms     map[string]string // map name → project
}

func readMigrationMapping(path string) (migrationMapping, error) {
	m := migrationMapping{products: map[string]string{}, kvms: map[string]string{}}
	if path == "" {
		return m, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return m, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 || !projectIDRE.MatchString(fields[2]) {
			return m, fmt.Errorf("%s:%d: want `product <id> <project>` or `kvm <map> <project>`", path, n)
		}
		switch fields[0] {
		case "product":
			m.products[fields[1]] = fields[2]
		case "kvm":
			m.kvms[fields[1]] = fields[2]
		default:
			return m, fmt.Errorf("%s:%d: unknown kind %q", path, n, fields[0])
		}
	}
	return m, sc.Err()
}

type migration struct {
	fs      *firestore.Client
	mapping migrationMapping
	apply   bool
	out     io.Writer
	pending int
}

func (m *migration) run(ctx context.Context) error {
	verb := "would set"
	if m.apply {
		verb = "set"
	}
	fmt.Fprintf(m.out, "Firestore migration (%s).\n\n", map[bool]string{true: "applying changes", false: "dry run; nothing is changed"}[m.apply])

	productProject := map[string]string{}
	if err := m.each(ctx, "api_products", func(doc *firestore.DocumentSnapshot) error {
		if p, _ := doc.Data()["project"].(string); p != "" {
			productProject[doc.Ref.ID] = p
			return nil
		}
		p, ok := m.mapping.products[doc.Ref.ID]
		if !ok {
			m.pending++
			fmt.Fprintf(m.out, "NEEDS PROJECT  product %s\n", doc.Ref.ID)
			return nil
		}
		productProject[doc.Ref.ID] = p
		fmt.Fprintf(m.out, "%-14s product %s project=%s\n", strings.ToUpper(verb), doc.Ref.ID, p)
		return m.update(ctx, doc.Ref, p)
	}); err != nil {
		return err
	}

	if err := m.each(ctx, "apps", func(doc *firestore.DocumentSnapshot) error {
		data := doc.Data()
		if p, _ := data["project"].(string); p != "" {
			return nil
		}
		projects := map[string]bool{}
		ids, _ := data["product_ids"].([]any)
		for _, id := range ids {
			projects[productProject[fmt.Sprint(id)]] = true
		}
		if len(projects) != 1 || projects[""] {
			m.pending++
			fmt.Fprintf(m.out, "NEEDS PROJECT  app %s (its products don't all belong to one project)\n", doc.Ref.ID)
			return nil
		}
		var p string
		for p = range projects {
		}
		fmt.Fprintf(m.out, "%-14s app %s project=%s\n", strings.ToUpper(verb), doc.Ref.ID, p)
		return m.update(ctx, doc.Ref, p)
	}); err != nil {
		return err
	}

	return m.each(ctx, "kvm", func(doc *firestore.DocumentSnapshot) error {
		if strings.Contains(doc.Ref.ID, "__") {
			return nil
		}
		p, ok := m.mapping.kvms[doc.Ref.ID]
		if !ok {
			m.pending++
			fmt.Fprintf(m.out, "NEEDS PROJECT  kvm %s\n", doc.Ref.ID)
			return nil
		}
		dest := p + "__" + doc.Ref.ID
		fmt.Fprintf(m.out, "%-14s kvm %s -> kvm/%s\n", strings.ToUpper(strings.Replace(verb, "set", "copy", 1)), doc.Ref.ID, dest)
		if !m.apply {
			return nil
		}
		_, err := m.fs.Collection("kvm").Doc(dest).Set(ctx, doc.Data())
		return err
	})
}

func (m *migration) each(ctx context.Context, collection string, fn func(*firestore.DocumentSnapshot) error) error {
	docs, err := m.fs.Collection(collection).Documents(ctx).GetAll()
	if err != nil && err != iterator.Done {
		return fmt.Errorf("reading %s: %w", collection, err)
	}
	sort.Slice(docs, func(i, j int) bool { return docs[i].Ref.ID < docs[j].Ref.ID })
	for _, d := range docs {
		if err := fn(d); err != nil {
			return fmt.Errorf("%s/%s: %w", collection, d.Ref.ID, err)
		}
	}
	return nil
}

func (m *migration) update(ctx context.Context, ref *firestore.DocumentRef, project string) error {
	if !m.apply {
		return nil
	}
	_, err := ref.Update(ctx, []firestore.Update{{Path: "project", Value: project}})
	return err
}

func (m *migration) result() int {
	if m.pending > 0 {
		fmt.Fprintf(m.out, "\n%d item(s) still need a project. Add them to the mapping file; until then their keys and maps won't work.\n", m.pending)
		return 1
	}
	fmt.Fprintln(m.out, "\nNothing left to migrate.")
	return 0
}
