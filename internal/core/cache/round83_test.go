package cache

import (
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 83: a consensus negative is cached 30-60s whatever
// the SOA claims; the stored/served TTLs are capped too.
func TestRound83ConsensusNegativeTTLWindow(t *testing.T) {
	c := NewCache(1000, 60, 3600)
	defer c.Close()
	req := new(dns.Msg)
	req.SetQuestion("gone.example.net.", dns.TypeA)
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeNameError)
	soa, _ := dns.NewRR("example.net. 86400 IN SOA ns1.example.net. host.example.net. 1 7200 900 1209600 86400")
	resp.Ns = append(resp.Ns, soa)

	c.PutRequestNegativeConsensus(req, resp)
	got, stale := c.LookupRequest(req)
	if got == nil || stale || got.Rcode != dns.RcodeNameError {
		t.Fatalf("consensus negative not cached: %v stale=%t", got, stale)
	}
	for _, rr := range got.Ns {
		if rr.Header().Ttl > 60 {
			t.Fatalf("stored SOA TTL %d exceeds 60s cap", rr.Header().Ttl)
		}
	}
	// Entry lifetime inside [30,60]s.
	key := c.cacheKey(req.Question[0], VariantOf(req))
	shard := c.getShard(key)
	shard.mu.RLock()
	entry := shard.entries[key]
	shard.mu.RUnlock()
	if entry == nil {
		t.Fatal("entry missing")
	}
	life := entry.expireAt.Sub(entry.cachedAt)
	if life < 30*time.Second || life > 60*time.Second {
		t.Fatalf("consensus negative lifetime %v outside 30-60s", life)
	}
}
