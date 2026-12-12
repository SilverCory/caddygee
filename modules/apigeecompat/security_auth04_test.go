package apigeecompat

import (
	"fmt"
	"testing"
	"time"
)

// --- AUTH-04 ---------------------------------------------------------------

func TestSecurity_AUTH04_CacheEvictsAndKeepsFoundEntries(t *testing.T) {
	c := newTTLCache[string](time.Minute)
	c.maxEntries, c.maxNegative = 3, 2
	val := func(s string) *string { return &s }
	for _, k := range []string{"a", "b", "c"} {
		c.Set(k, val(k))
	}
	c.Get("a") // a is now most recently used
	c.Set("d", val("d"))
	if _, ok := c.Get("b"); ok {
		t.Error("least recently used entry b was not evicted")
	}
	for _, k := range []string{"a", "c", "d"} {
		if _, ok := c.Get(k); !ok {
			t.Errorf("entry %s evicted early", k)
		}
	}
	for i := 0; i < 1000; i++ {
		c.Set(fmt.Sprint("random-", i), nil)
	}
	if n := c.Len(); n != 5 {
		t.Errorf("cache holds %d entries, want 3 found + 2 negative", n)
	}
	for _, k := range []string{"a", "c", "d"} {
		if _, ok := c.Get(k); !ok {
			t.Errorf("negative lookups evicted found entry %s", k)
		}
	}

	short := newTTLCache[string](5 * time.Minute)
	if short.negTTL > 10*time.Second {
		t.Errorf("negative entries live %v, want at most 10s", short.negTTL)
	}
	short.negTTL = time.Millisecond
	short.Set("unknown", nil)
	short.Set("known", val("k"))
	time.Sleep(5 * time.Millisecond)
	if _, ok := short.Get("unknown"); ok {
		t.Error("negative entry outlived its short TTL")
	}
	if _, ok := short.Get("known"); !ok {
		t.Error("found entry expired with the negative TTL")
	}
}
