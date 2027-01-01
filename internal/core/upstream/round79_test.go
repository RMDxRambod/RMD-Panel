package upstream

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// tcpOnlyResolver answers over TCP only: the UDP query to
// its port is refused at once and queryOne's TCP fallback
// (round 79) carries the answer. That keeps these tests
// honest in sandboxes where UDP sendto is blocked, and it
// exercises the fallback on every attempt.
type tcpOnlyResolver struct {
	addr string
	hits atomic.Int64
}

func newTCPOnlyResolver(t *testing.T, a answer) *tcpOnlyResolver {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	r := &tcpOnlyResolver{addr: ln.Addr().String()}
	done := make(chan struct{})
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, req *dns.Msg) {
			r.hits.Add(1)
			if a.delay > 0 {
				select {
				case <-time.After(a.delay):
				case <-done:
					return
				}
			}
			if a.silent {
				return
			}
			m := new(dns.Msg)
			m.SetRcode(req, a.rcode)
			if a.ip != "" {
				rr, _ := dns.NewRR(req.Question[0].Name +
					" 30 IN A " + a.ip)
				m.Answer = append(m.Answer, rr)
			}
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() {
		close(done)
		_ = srv.Shutdown()
	})
	return r
}

// Round 79: two fast suspect votes must not sideline a
// healthy third upstream. The first suspect launches every
// remaining upstream at once, and consensus waits a short
// grace for attempts in flight -- so the healthy resolver
// behind the hedge answers for real and wins.
func TestRound79SuspectConsensusWaitsForHealthyThird(t *testing.T) {
	nx1 := newTCPOnlyResolver(t, answer{rcode: dns.RcodeNameError})
	nx2 := newTCPOnlyResolver(t, answer{rcode: dns.RcodeNameError})
	healthy := newTCPOnlyResolver(t, answer{
		rcode: dns.RcodeSuccess, ip: "198.51.100.9",
		delay: 50 * time.Millisecond})
	p := newTestPool(t, []string{nx1.addr, nx2.addr, healthy.addr},
		2*time.Second, true, "")

	start := time.Now()
	resp, _, addr, err := p.Exchange(query(probeName))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if addr != healthy.addr || resp.Rcode != dns.RcodeSuccess ||
		firstA(resp) != "198.51.100.9" {
		t.Fatalf("suspect consensus beat healthy third: addr=%s resp=%v",
			addr, resp)
	}
	// Launched on the first suspect, not after the 200ms
	// hedge: the healthy answer lands near its own delay.
	if elapsed > 190*time.Millisecond {
		t.Fatalf("healthy third launched late: elapsed %v", elapsed)
	}
}

// Round 79: consensus still stands when the in-flight
// attempt never answers -- after the short grace, not the
// full exchange timeout.
func TestRound79SuspectConsensusAfterGrace(t *testing.T) {
	nx1 := newTCPOnlyResolver(t, answer{rcode: dns.RcodeNameError})
	nx2 := newTCPOnlyResolver(t, answer{rcode: dns.RcodeNameError})
	silent := newTCPOnlyResolver(t, answer{
		silent: true, delay: 3 * time.Second})
	p := newTestPool(t, []string{nx1.addr, nx2.addr, silent.addr},
		2*time.Second, true, "")

	start := time.Now()
	resp, _, _, err := p.Exchange(query(probeName))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if resp.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode = %s, want NXDOMAIN consensus",
			dns.RcodeToString[resp.Rcode])
	}
	if elapsed < 150*time.Millisecond {
		t.Fatalf("consensus declared before in-flight grace: %v", elapsed)
	}
	if elapsed > time.Second {
		t.Fatalf("consensus waited out the silent upstream: %v", elapsed)
	}
}

// Round 79: a UDP error (nothing bound on UDP -- ICMP
// refused, the shape of UDP/53 filtered on the path) retries
// over TCP to the same upstream inside the same budget.
func TestRound79UDPErrorFallsBackToTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	var tcpHits atomic.Int64
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, req *dns.Msg) {
			tcpHits.Add(1)
			m := new(dns.Msg)
			m.SetReply(req)
			rr, _ := dns.NewRR(req.Question[0].Name +
				" 30 IN A 203.0.113.44")
			m.Answer = append(m.Answer, rr)
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	p := newTestPool(t, []string{ln.Addr().String()},
		2*time.Second, true, "")
	resp, _, addr, err := p.Exchange(query(probeName))
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if addr != ln.Addr().String() || firstA(resp) != "203.0.113.44" {
		t.Fatalf("TCP fallback answer = %v from %s", resp, addr)
	}
	if tcpHits.Load() != 1 {
		t.Fatalf("tcp hits = %d, want 1", tcpHits.Load())
	}
}

// Round 79: the TCP retry lives inside the exchange budget.
// A silent upstream on both transports costs one timeout,
// not two.
func TestRound79TCPFallbackStaysInBudget(t *testing.T) {
	silent := newTCPOnlyResolver(t, answer{
		silent: true, delay: 2 * time.Second})
	p := newTestPool(t, []string{silent.addr},
		300*time.Millisecond, true, "")

	start := time.Now()
	_, _, _, err := p.Exchange(query(probeName))
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("silent upstream must error")
	}
	if elapsed > 700*time.Millisecond {
		t.Fatalf("exchange outlived its budget: %v", elapsed)
	}
}

// Round 79: a mixed public+private suspect fallback loses
// its private addresses; a pure-sinkhole fallback is left
// exactly as the consensus answer it is.
func TestRound79StripSinkholeAddresses(t *testing.T) {
	mk := func(records ...string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(probeName, dns.TypeA)
		for _, text := range records {
			rr, err := dns.NewRR(text)
			if err != nil {
				t.Fatal(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		return m
	}

	mixed := mk(
		probeName+" 30 IN A 192.168.1.50",
		probeName+" 30 IN A 203.0.113.9",
		probeName+" 30 IN A 100.64.0.7",
	)
	extra, _ := dns.NewRR("other.example. 30 IN A 10.0.0.9")
	mixed.Extra = append(mixed.Extra, extra)
	if !SuspectAnswer(mixed) {
		t.Fatal("mixed public+private must be suspect")
	}
	if !StripSinkholeAddresses(mixed) {
		t.Fatal("mixed answer: nothing stripped")
	}
	if len(mixed.Answer) != 1 || firstA(mixed) != "203.0.113.9" {
		t.Fatalf("mixed answer after strip = %v", mixed.Answer)
	}
	if len(mixed.Extra) != 0 {
		t.Fatalf("private additional survived strip: %v", mixed.Extra)
	}

	pure := mk(probeName + " 30 IN A 192.168.1.50")
	if StripSinkholeAddresses(pure) {
		t.Fatal("pure-sinkhole fallback must be untouched")
	}
	if len(pure.Answer) != 1 {
		t.Fatalf("pure-sinkhole answer changed: %v", pure.Answer)
	}

	real := mk(probeName + " 30 IN A 203.0.113.9")
	if StripSinkholeAddresses(real) || len(real.Answer) != 1 {
		t.Fatal("real answer must be untouched")
	}
}
