package apigeecompat

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestSecurity_POL10_QuotaAllowsExactlyTheLimit(t *testing.T) {
	q := &Quota{Allow: 3, Interval: 3600, Collection: "quotas", fsClient: polEmulator(t), logger: zap.NewNop()}
	for i := 1; i <= 5; i++ {
		next := &polNextRec{}
		w := httptest.NewRecorder()
		_ = q.ServeHTTP(w, polReq("GET", "/", polFS()), next)
		if want := i <= 3; next.ran.Load() != want {
			t.Errorf("request %d: passed=%v (status %d), want %v", i, next.ran.Load(), w.Code, want)
		}
	}
}

func TestSecurity_POL10_QuotaFailsClosedOnFirestoreError(t *testing.T) {
	q := &Quota{Allow: 100, Interval: 60, Collection: "quotas", fsClient: polDeadFirestore(t), logger: zap.NewNop()}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	next := &polNextRec{}
	w := httptest.NewRecorder()
	_ = q.ServeHTTP(w, polReq("GET", "/", polFS()).WithContext(context.WithValue(ctx, flowStateKey, polFS())), next)
	if next.ran.Load() {
		t.Errorf("quota could not reach Firestore and passed the request through (status %d)", w.Code)
	}
}

func TestSecurity_POL10_QuotaHoldsUnderConcurrency(t *testing.T) {
	cl := polEmulator(t)
	q := &Quota{Allow: 10, Interval: 3600, Collection: "quotas", IdentifierRef: "id", fsClient: cl, logger: zap.NewNop()}
	var passed int64
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			fs := polFS()
			fs.Set("id", "pol10-contended")
			next := &polNextRec{}
			_ = q.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", fs), next)
			if next.ran.Load() {
				atomic.AddInt64(&passed, 1)
			}
		}()
	}
	wg.Wait()
	if passed > 10 {
		t.Errorf("allow=10 but %d of 50 concurrent requests passed", passed)
	}
}

func TestSecurity_POL11_QuotaCountersAreScoped(t *testing.T) {
	cl := polEmulator(t)
	a := &Quota{Allow: 1000, Interval: 3600, Collection: "quotas", fsClient: cl, logger: zap.NewNop()}
	b := &Quota{Allow: 5, Interval: 3600, Collection: "quotas", fsClient: cl, logger: zap.NewNop()}
	for i := 0; i < 5; i++ {
		_ = a.ServeHTTP(httptest.NewRecorder(), polReq("GET", "/", polFS()), polNoop)
	}
	w := httptest.NewRecorder()
	_ = b.ServeHTTP(w, polReq("GET", "/", polFS()), polNoop)
	if w.Code == http.StatusTooManyRequests {
		t.Error("another proxy's traffic exhausted this quota: counters are shared across policies")
	}

	c := &Quota{Allow: 1, Interval: 3600, Collection: "quotas", IdentifierRef: "id", fsClient: cl, logger: zap.NewNop()}
	for _, id := range []string{"client.x", "client/x"} {
		fs := polFS()
		fs.Set("id", id)
		w := httptest.NewRecorder()
		_ = c.ServeHTTP(w, polReq("GET", "/", fs), polNoop)
		if w.Code == http.StatusTooManyRequests {
			t.Errorf("identifier %q shares a counter with another identifier after sanitising", id)
		}
	}
}

// FuzzPOL2QuotaCounterKeyDistinct: two counters with different projects or
// identifiers never share a key.
func FuzzPOL2QuotaCounterKeyDistinct(f *testing.F) {
	f.Add("project-a", "alice", "project-b", "alice")
	f.Add("project-a", "a\x00b", "project-a\x00a", "b")
	f.Add("p", "a_b", "p", "a/b")
	f.Fuzz(func(t *testing.T, p1, id1, p2, id2 string) {
		if p1 == p2 && id1 == id2 {
			return
		}
		q := &Quota{Allow: 10, Interval: 60, PolicyName: "Q", IdentifierRef: "id"}
		if q.counterKey(p1, id1) == q.counterKey(p2, id2) {
			if strings.Contains(p1+p2, "\x00") {
				// Project IDs can't hold NUL (admin_auth projectIDRE); only
				// those inputs can collide by construction.
				return
			}
			t.Fatalf("(%q, %q) and (%q, %q) share a quota counter", p1, id1, p2, id2)
		}
	})
}
