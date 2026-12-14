package apigeecompat

import (
	"bytes"
	"fmt"
	"runtime"
	"testing"
	"time"
)

func TestSecurity_AUTH04_NegativeKeyCacheIsBounded(t *testing.T) {
	c := newTTLCache[apiKeyDoc](5 * time.Minute)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	const n = 300_000
	for i := 0; i < n; i++ {
		c.Set(hashKey(fmt.Sprintf("random-%d", i)), nil)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	grown := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	if grown > 16<<20 {
		t.Errorf("caching %d unknown API keys grew the heap by %d MiB and nothing evicts them: random keys from any client exhaust gateway memory", n, grown>>20)
	}
	runtime.KeepAlive(c)
}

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

// FuzzAUTH2TTLCacheBudgets: whatever sequence of sets and gets runs, the
// cache never holds more than its two budgets, a not-found entry never pushes
// out a found one, and the found entry just stored is always retrievable.
func FuzzAUTH2TTLCacheBudgets(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 0x80, 0x81, 0x82, 0x83, 0x84, 0x85})
	f.Add(bytes.Repeat([]byte{0x90, 0x10}, 40))
	f.Add([]byte("01297\xb9"))
	f.Fuzz(func(t *testing.T, ops []byte) {
		c := newTTLCache[string](time.Minute)
		c.maxEntries, c.maxNegative = 4, 3
		val := "v"
		for _, op := range ops {
			key := fmt.Sprint(op & 0x0f)
			switch {
			case op&0x80 != 0:
				before := c.found.Len()
				v, wasFound := c.Get(key)
				c.Set(key, nil)
				want := before
				if wasFound && v != nil {
					want--
				}
				if c.found.Len() != want {
					t.Fatalf("caching %q as not found changed the found entries from %d to %d", key, before, c.found.Len())
				}
			case op&0x40 != 0:
				c.Get(key)
			default:
				c.Set(key, &val)
				if v, ok := c.Get(key); !ok || v == nil {
					t.Fatalf("found entry %q is gone right after it was stored", key)
				}
			}
			if n := c.Len(); n > c.maxEntries+c.maxNegative || c.found.Len() > c.maxEntries || c.missing.Len() > c.maxNegative {
				t.Fatalf("cache holds %d entries (%d found, %d missing), budgets are %d+%d", n, c.found.Len(), c.missing.Len(), c.maxEntries, c.maxNegative)
			}
		}
	})
}
