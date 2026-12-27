package dns

import (
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
)

// Round 20 bug 9: a dead serve loop must not report ready, and
// EnsureTLSListeners must restart it.
func TestRound20DeadListenerNotReadyAndEnsureRestarts(t *testing.T) {
	valid := selfSignedTLS(t)
	var s *Server
	for attempt := 0; ; attempt++ {
		seen := map[int]bool{}
		next := func() int {
			for {
				p := freePort(t)
				if !seen[p] {
					seen[p] = true
					return p
				}
			}
		}
		s = NewServer(stubHandler{}, valid,
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
			"127.0.0.1", next(), next(), next())
		s.SetTransportHostname("localhost")
		if err := s.Start(); err == nil {
			break
		}
		if attempt > 20 {
			t.Fatal("could not start server")
		}
	}
	defer s.Stop()
	markProbeOK(s)
	deadline := time.Now().Add(2 * time.Second)
	for {
		doh, dot, avail := s.TransportsState()
		if doh && dot && avail {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("initial state doh=%v dot=%v avail=%v", doh, dot, avail)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Simulate both serve loops dying while the server structs
	// stay non-nil (the old false-ready shape).
	s.dotServingGen.Store(0)
	s.dohServingGen.Store(0)
	if doh, dot, _ := s.TransportsState(); doh || dot {
		t.Fatalf("dead listeners reported ready: doh=%v dot=%v", doh, dot)
	}
	if err := s.EnsureTLSListeners(); err != nil {
		t.Fatalf("EnsureTLSListeners: %v", err)
	}
	markProbeOK(s)
	deadline = time.Now().Add(2 * time.Second)
	for {
		doh, dot, avail := s.TransportsState()
		if doh && dot && avail {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after ensure doh=%v dot=%v avail=%v", doh, dot, avail)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Round 20 bug 10: pre-rate-limited path spends no second token,
// and alternate IP spellings share one bucket.
func TestRound20PreRateLimitedAndCanonicalBucket(t *testing.T) {
	c := cache.NewCache(1000, 60, 3600)
	defer c.Close()
	h := NewHandler(&dummyAccess{}, c, matcher.NewMatcher(),
		upstream.NewUpstreamPool([]string{"1.1.1.1:53"}, 2*time.Second, true, ""),
		nil, "198.51.100.1")
	h.limiter.Store(limiterAt(1, newFakeClock()))
	const ip = "203.0.113.40"
	req := new(dns.Msg)
	req.SetQuestion("playvalorant.com.", dns.TypeA)
	for i := 0; i < minRateLimitBurst; i++ {
		// Alternate spellings of the same address.
		spelling := ip
		if i%2 == 1 {
			spelling = "::ffff:" + ip
		}
		if resp := h.ProcessQuery(req, spelling, "TCP"); resp == nil ||
			resp.Rcode == dns.RcodeRefused {
			t.Fatalf("burst query %d refused", i+1)
		}
	}
	if resp := h.ProcessQuery(req, ip, "TCP"); resp == nil ||
		resp.Rcode != dns.RcodeRefused {
		t.Fatalf("over-limit query = %v, want REFUSED (canonical bucket split?)", resp)
	}
	// The personal-DoH path already spent its one token at the
	// link check: no second spend, so the query still answers.
	if resp := h.ProcessQueryPreRateLimited(req, ip, "DoH"); resp == nil ||
		resp.Rcode == dns.RcodeRefused {
		t.Fatalf("pre-rate-limited query refused: %v", resp)
	}
}
