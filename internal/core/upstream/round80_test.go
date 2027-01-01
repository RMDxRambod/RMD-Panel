package upstream

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"
)

// Round 80: ipCache/cnameCache eviction. At 4096 entries both
// caches cleared wholesale, so one new relay target evicted the
// entire warm working set and the next burst re-resolved all of
// it through the shared upstream budget. Eviction is gradual
// now: expired entries first, then a quarter of what remains.
func TestRound80TrimUpstreamCacheIsGradual(t *testing.T) {
	now := time.Now()
	m := make(map[string]ipCacheEntry, upstreamCacheCap)
	for i := range upstreamCacheCap {
		m[fmt.Sprintf("host-%d.example.com", i)] = ipCacheEntry{
			expires: now.Add(time.Minute),
		}
	}
	trimUpstreamCache(m, func(e ipCacheEntry) bool {
		return !now.Before(e.expires)
	})
	if want := upstreamCacheCap - upstreamCacheCap/4; len(m) != want {
		t.Errorf("after trim len = %d, want %d (a quarter evicted, not all)", len(m), want)
	}

	// Expired entries go before any live one: a cache that is
	// half expired drops to the live half and no further.
	m = make(map[string]ipCacheEntry, upstreamCacheCap)
	for i := range upstreamCacheCap {
		exp := now.Add(time.Minute)
		if i%2 == 0 {
			exp = now.Add(-time.Minute)
		}
		m[fmt.Sprintf("host-%d.example.com", i)] = ipCacheEntry{expires: exp}
	}
	trimUpstreamCache(m, func(e ipCacheEntry) bool {
		return !now.Before(e.expires)
	})
	if want := upstreamCacheCap / 2; len(m) != want {
		t.Errorf("after trim len = %d, want %d (only expired evicted)", len(m), want)
	}
	for k, e := range m {
		if !now.Before(e.expires) {
			t.Errorf("expired entry %q survived the trim", k)
		}
	}

	// Below the cap nothing is evicted.
	m = map[string]ipCacheEntry{"a.example.com": {expires: now.Add(-time.Minute)}}
	trimUpstreamCache(m, func(e ipCacheEntry) bool { return true })
	if len(m) != 1 {
		t.Errorf("below-cap trim evicted entries: len = %d, want 1", len(m))
	}
}

// The same through LookupIP itself: filling the cache to the
// cap and resolving one more host keeps most of the warm set.
func TestRound80LookupIPCacheEvictionKeepsWarmEntries(t *testing.T) {
	p := &UpstreamPool{ipCache: make(map[string]ipCacheEntry, upstreamCacheCap)}
	for i := range upstreamCacheCap {
		p.ipCache[fmt.Sprintf("host-%d.example.com", i)] = ipCacheEntry{
			addrs:   []netip.Addr{netip.MustParseAddr("203.0.113.1")},
			expires: time.Now().Add(time.Minute),
		}
	}
	p.lookupIPFunc = func(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
		return []netip.Addr{netip.MustParseAddr("203.0.113.2")}, time.Minute, nil
	}

	if _, err := p.LookupIP(context.Background(), "new.example.com"); err != nil {
		t.Fatalf("LookupIP: %v", err)
	}
	p.ipMu.Lock()
	defer p.ipMu.Unlock()
	if _, ok := p.ipCache["new.example.com"]; !ok {
		t.Error("new entry not cached")
	}
	if want := upstreamCacheCap - upstreamCacheCap/4 + 1; len(p.ipCache) != want {
		t.Errorf("cache len = %d, want %d (quarter evicted + new entry, not clear-all)",
			len(p.ipCache), want)
	}
}
