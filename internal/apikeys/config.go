// Package apikeys syncs API products, apps and keys from a consumers file in
// each proxy folder into the Firestore collections verify_api_key reads, and
// keeps each key in Secret Manager for the consumers allowed to read it.
package apikeys

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"caddygee/internal/apigee"
	"caddygee/internal/basepath"
)

// DefaultFileName is the consumers file read from each proxy folder when no
// other name is given. Callers with one file per environment pass their own.
const DefaultFileName = "consumers.yaml"

var (
	nameRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	quotaRE  = regexp.MustCompile(`^([1-9][0-9]*)/(minute|hour|day)$`)
	memberRE = regexp.MustCompile(`^(user|serviceAccount|group|domain|principal|principalSet):\S+$`)
)

type file struct {
	Product struct {
		Quota string `yaml:"quota"`
	} `yaml:"product"`
	Consumers map[string]struct {
		Readers  []string `yaml:"readers"`
		Rotation int64    `yaml:"rotation"`
		Enabled  *bool    `yaml:"enabled"`
	} `yaml:"consumers"`
}

// API is one proxy's product and consumers.
type API struct {
	Name          string
	BasePaths     []string
	QuotaLimit    int64
	QuotaInterval int64
	QuotaTimeUnit string
	Consumers     []Consumer
}

// Consumer is one app holding one key for an API.
type Consumer struct {
	Name     string
	Readers  []string
	Rotation int64
	Enabled  bool
}

// AppID is the Firestore apps document ID. Names can't contain "_", so the
// ID can't be shared by two API and consumer pairs.
func AppID(api, consumer string) string { return api + "_" + consumer }

// SecretID is the Secret Manager secret holding the app's key.
func SecretID(appID string) string { return "apikey_" + appID }

// Load reads <dir>/<api>/<fileName> for every proxy that has one, taking the
// product's base paths from the proxy's bundle in <dir>/<api>/apiproxy. It
// reports every invalid file, not just the first.
func Load(dir, fileName string) ([]API, error) {
	if fileName == "" || filepath.Base(fileName) != fileName || strings.HasPrefix(fileName, ".") {
		return nil, fmt.Errorf("file name %q must be a plain file name, such as %s", fileName, DefaultFileName)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var (
		apis []API
		errs []error
	)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		path := filepath.Join(dir, e.Name(), fileName)
		b, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		api, err := parse(e.Name(), b)
		if err == nil {
			api.BasePaths, err = basePaths(filepath.Join(dir, e.Name(), "apiproxy"))
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", path, err))
			continue
		}
		apis = append(apis, api)
	}
	return apis, errors.Join(errs...)
}

func parse(name string, b []byte) (API, error) {
	api := API{Name: name}
	if !nameRE.MatchString(name) {
		return api, fmt.Errorf("proxy folder %q must be lowercase letters, digits and hyphens", name)
	}
	var f file
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return api, err
	}

	var errs []error
	if q := f.Product.Quota; q != "" {
		m := quotaRE.FindStringSubmatch(q)
		if m == nil {
			errs = append(errs, fmt.Errorf("product.quota %q must be <limit>/<minute|hour|day>, e.g. 200/minute", q))
		} else {
			api.QuotaLimit, _ = strconv.ParseInt(m[1], 10, 64)
			api.QuotaInterval = 1
			api.QuotaTimeUnit = m[2]
		}
	}

	names := make([]string, 0, len(f.Consumers))
	for n := range f.Consumers {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c := f.Consumers[n]
		where := "consumers." + n
		if !nameRE.MatchString(n) {
			errs = append(errs, fmt.Errorf("%s: consumer names must be lowercase letters, digits and hyphens", where))
		}
		if len(c.Readers) == 0 {
			errs = append(errs, fmt.Errorf("%s: readers is required, or nobody can read the key", where))
		}
		for _, m := range c.Readers {
			if !memberRE.MatchString(m) {
				errs = append(errs, fmt.Errorf("%s: reader %q must be an IAM member such as user:name@example.com or serviceAccount:sa@project.iam.gserviceaccount.com", where, m))
			}
		}
		if c.Rotation < 0 {
			errs = append(errs, fmt.Errorf("%s: rotation must be 1 or more", where))
		}
		api.Consumers = append(api.Consumers, Consumer{
			Name:     n,
			Readers:  sortedUnique(c.Readers),
			Rotation: max(c.Rotation, 1),
			Enabled:  c.Enabled == nil || *c.Enabled,
		})
	}
	return api, errors.Join(errs...)
}

func basePaths(bundleDir string) ([]string, error) {
	bundle, err := apigee.ParseBundle(bundleDir)
	if err != nil {
		return nil, fmt.Errorf("reading base paths from the bundle: %w", err)
	}
	var paths []string
	for _, ep := range bundle.ProxyEndpoints {
		bp := strings.TrimSpace(ep.HTTPProxyConnection.BasePath)
		if err := basepath.Check(bp); err != nil {
			if errors.Is(err, basepath.ErrRoot) {
				return nil, fmt.Errorf("proxy endpoint %q has no base path or /; the gateway doesn't route a proxy at / and a product for it would cover nothing. Give it a base path such as /orders", ep.Name)
			}
			return nil, fmt.Errorf("proxy endpoint %q: %w", ep.Name, err)
		}
		paths = append(paths, bp)
	}
	if len(paths) == 0 {
		return nil, errors.New("the bundle has no proxy endpoints")
	}
	return sortedUnique(paths), nil
}

func sortedUnique(s []string) []string {
	out := append([]string(nil), s...)
	sort.Strings(out)
	return slices.Compact(out)
}
