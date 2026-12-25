package cache

import (
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 9 item 16: eviction frees headroom in one pass, so a
// full shard does not rescan on every Put, and earliest-expiry
// entries go first.
func TestRound9EvictHeadroom(t *testing.T) {
	c := NewCache(6400, 60, 86400) // shard cap 100
	defer c.Close()
	shard := c.shards[0]
	now := time.Now()
	shard.mu.Lock()
	for i := 0; i < 100; i++ {
		key := fmt.Sprintf("k%03d", i)
		shard.entries[key] = &cacheEntry{
			size: 100, cachedAt: now,
			expireAt: now.Add(time.Duration(i+1) * time.Minute),
			msg:      &dns.Msg{},
		}
		shard.bytes += 100
	}
	c.evictLocked(shard, now, 100)
	got := len(shard.entries)
	_, earliestKept := shard.entries["k000"]
	shard.mu.Unlock()
	if got > 88 {
		t.Fatalf("entries after evict = %d, want headroom below cap 100", got)
	}
	if earliestKept {
		t.Fatal("earliest-expiry entry survived eviction")
	}
}
