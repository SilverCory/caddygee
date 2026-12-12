package apigeecompat

import (
	"container/list"
	"sync"
	"time"
)

const (
	// defaultCacheMaxEntries bounds the found (non-nil) entries of a cache.
	defaultCacheMaxEntries = 10000
	// defaultCacheMaxNegative bounds the not-found (nil) entries. They have
	// their own budget, so a flood of random lookups can't evict found entries.
	defaultCacheMaxNegative = 4096
	// defaultNegativeTTL keeps not-found entries briefly, so an item created
	// after a miss is found soon and random lookups don't linger.
	defaultNegativeTTL = 10 * time.Second
)

// ttlCache is an in-memory cache with per-entry TTL and a bounded number of
// entries, evicting the least recently used. Safe for concurrent use.
//
// A nil value caches a negative lookup (for example a Firestore NotFound). Nil
// entries expire after negTTL and count against maxNegative, not maxEntries.
type ttlCache[V any] struct {
	mu          sync.Mutex
	entries     map[string]*list.Element
	found       *list.List // front is most recently used
	missing     *list.List
	ttl         time.Duration
	negTTL      time.Duration
	maxEntries  int
	maxNegative int
}

type ttlEntry[V any] struct {
	key     string
	value   *V
	expires time.Time
}

func newTTLCache[V any](ttl time.Duration) *ttlCache[V] {
	return &ttlCache[V]{
		entries:     make(map[string]*list.Element),
		found:       list.New(),
		missing:     list.New(),
		ttl:         ttl,
		negTTL:      min(ttl, defaultNegativeTTL),
		maxEntries:  defaultCacheMaxEntries,
		maxNegative: defaultCacheMaxNegative,
	}
}

func (c *ttlCache[V]) listFor(v *V) *list.List {
	if v == nil {
		return c.missing
	}
	return c.found
}

// Get returns the cached value and true if the key is present and not expired.
// The value may be nil (negative-lookup sentinel).
func (c *ttlCache[V]) Get(key string) (*V, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	el, ok := c.entries[key]
	if !ok {
		return nil, false
	}
	e := el.Value.(*ttlEntry[V])
	l := c.listFor(e.value)
	if time.Now().After(e.expires) {
		l.Remove(el)
		delete(c.entries, key)
		return nil, false
	}
	l.MoveToFront(el)
	return e.value, true
}

// Set stores a value. v may be nil to cache a negative lookup.
func (c *ttlCache[V]) Set(key string, v *V) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		c.listFor(el.Value.(*ttlEntry[V]).value).Remove(el)
		delete(c.entries, key)
	}
	ttl, limit := c.ttl, c.maxEntries
	if v == nil {
		ttl, limit = c.negTTL, c.maxNegative
	}
	l := c.listFor(v)
	c.entries[key] = l.PushFront(&ttlEntry[V]{key: key, value: v, expires: time.Now().Add(ttl)})
	for l.Len() > limit {
		oldest := l.Back()
		l.Remove(oldest)
		delete(c.entries, oldest.Value.(*ttlEntry[V]).key)
	}
}

// Delete removes a key from the cache.
func (c *ttlCache[V]) Delete(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[key]; ok {
		c.listFor(el.Value.(*ttlEntry[V]).value).Remove(el)
		delete(c.entries, key)
	}
}

// Len returns the number of entries, expired ones included.
func (c *ttlCache[V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}
