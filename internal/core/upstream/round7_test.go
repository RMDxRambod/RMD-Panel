package upstream

import (
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 7: swapping the exchange budget mid-exchange must not race,
// steal a slot from the new semaphore, or deadlock the release.
func TestRound7ExchangeBudgetSwapRace(t *testing.T) {
	// Dead upstream: exchanges run until timeout, holding slots.
	pool := NewUpstreamPool([]string{"127.0.0.1:59999"}, 300*time.Millisecond, false, "")
	semA := make(chan struct{}, 4)
	semB := make(chan struct{}, 4)
	pool.SetExchangeBudget(semA)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, _, _ = pool.Exchange(msg.Copy())
		}()
	}
	// Swap budgets repeatedly while exchanges hold slots.
	for i := 0; i < 50; i++ {
		pool.SetExchangeBudget(semB)
		pool.SetExchangeBudget(semA)
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("exchanges deadlocked after budget swap")
	}
	if len(semA) != 0 || len(semB) != 0 {
		t.Fatalf("slots leaked/stolen: semA=%d semB=%d", len(semA), len(semB))
	}
	_ = net.IPv4len
}
