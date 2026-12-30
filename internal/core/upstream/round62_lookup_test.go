package upstream

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Round 62: every relay connection re-resolved its target
// through the pool -- A and AAAA, uncached, uncoalesced. A
// store/asset burst of a few hundred parallel connections
// multiplied into twice as many upstream exchanges, drained
// the shared 512-attempt budget, and the relay then refused
// connections whose DNS had already steered the client to
// the node. LookupIP now caches per host (TTL-clamped) and
// coalesces concurrent lookups of the same host.
func TestRound62LookupIPCachesAndCoalesces(t *testing.T) {
	p := NewUpstreamPool([]string{"127.0.0.1:9"}, time.Second, false, "")
	var calls atomic.Int64
	p.lookupIPFunc = func(ctx context.Context, host string) ([]netip.Addr, time.Duration, error) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return []netip.Addr{netip.MustParseAddr("45.33.20.20")}, time.Minute, nil
	}

	// Concurrent burst for one host: one upstream lookup.
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			addrs, err := p.LookupIP(context.Background(), "auth.np.ac.playstation.net")
			if err != nil || len(addrs) != 1 {
				t.Errorf("LookupIP = %v, %v", addrs, err)
			}
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream lookups for 32 concurrent relays = %d, want 1", got)
	}

	// Sequential repeat inside the TTL: still cached.
	if _, err := p.LookupIP(context.Background(), "auth.np.ac.playstation.net"); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("upstream lookups after cached repeat = %d, want 1", got)
	}

	// A different host is a different entry.
	if _, err := p.LookupIP(context.Background(), "other.example.net"); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 2 {
		t.Fatalf("upstream lookups after second host = %d, want 2", got)
	}

	// Replacing the upstream list invalidates cached targets:
	// answers from the old resolvers must not outlive them.
	p.SetUpstreams([]string{"127.0.0.1:9"})
	if _, err := p.LookupIP(context.Background(), "auth.np.ac.playstation.net"); err != nil {
		t.Fatal(err)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("upstream lookups after SetUpstreams = %d, want 3", got)
	}
}

// Round 62: the client's advertised EDNS buffer is not
// forwarded upstream above 1232 either. Asking upstream for
// a 4096-byte datagram invites a fragmented reply on the
// node leg, and the answer is then truncated to 1232 for
// the client anyway -- the extra records only cost loss.
func TestRound62PrepareQueryCapsEDNSBuffer(t *testing.T) {
	p := NewUpstreamPool([]string{"127.0.0.1:9"}, time.Second, false, "")
	req := query(probeName)
	req.SetEdns0(4096, false)
	out := p.prepareQuery(req, nil)
	if opt := out.IsEdns0(); opt == nil || opt.UDPSize() != 1232 {
		t.Fatalf("upstream EDNS buffer = %v, want 1232", out.IsEdns0())
	}
	// The caller's message is not mutated.
	if opt := req.IsEdns0(); opt == nil || opt.UDPSize() != 4096 {
		t.Fatalf("prepareQuery mutated the caller's EDNS buffer: %v", req.IsEdns0())
	}
	// DO bit survives the cap.
	req2 := query(probeName)
	req2.SetEdns0(4096, true)
	out2 := p.prepareQuery(req2, nil)
	if opt := out2.IsEdns0(); opt == nil || !opt.Do() || opt.UDPSize() != 1232 {
		t.Fatalf("upstream EDNS = %v, want DO=1 buffer 1232", out2.IsEdns0())
	}
}
