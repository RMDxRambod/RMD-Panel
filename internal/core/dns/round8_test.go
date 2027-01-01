package dns

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"whiteprivatedns/internal/core/upstream"
)

// Round 8: identical concurrent misses coalesce (follower shares
// the leader's answer, with its own id/question); SERVFAIL answers
// are negative-cached briefly. Network-free: the sandbox blocks
// UDP replies, so the leader call is completed by hand.
func TestRound8MissCoalesceAndNegativeCache(t *testing.T) {
	pool := upstream.NewUpstreamPool([]string{"192.0.2.1:53"}, 200*time.Millisecond, false, "")
	h := &Handler{upstreams: pool, inflight: map[string]*missCall{}, negFail: map[string]time.Time{}}

	mk := func(id uint16, name string) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, dns.TypeA)
		m.Id = id
		return m
	}

	// Leader in flight; follower must share, not exchange.
	leaderReq := mk(100, "coalesce.whiteprivatedns.test.")
	call := &missCall{done: make(chan struct{})}
	h.inflight[missKey(leaderReq)] = call
	type result struct {
		resp   *dns.Msg
		shared bool
		err    error
	}
	done := make(chan result, 1)
	go func() {
		resp, shared, _, _, err := h.exchangeCoalesced(mk(101, "coalesce.whiteprivatedns.test."))
		done <- result{resp, shared, err}
	}()
	time.Sleep(50 * time.Millisecond)
	answer := new(dns.Msg)
	answer.SetReply(leaderReq)
	answer.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: leaderReq.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("93.184.216.34"),
	}}
	call.resp = answer
	close(call.done)
	select {
	case r := <-done:
		if r.err != nil || !r.shared || r.resp == nil || len(r.resp.Answer) != 1 || r.resp.Id != 101 {
			t.Fatalf("follower result = %+v", r)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("follower never returned")
	}

	// Negative cache: a fresh SERVFAIL entry answers immediately
	// with no upstream exchange (the pool address is unroutable,
	// so any exchange would take the full timeout).
	failReq := mk(200, "fail.whiteprivatedns.test.")
	h.negFail[missKey(failReq)] = time.Now().Add(servfailNegativeTTL)
	start := time.Now()
	resp, _, neg, _, err := h.exchangeCoalesced(failReq)
	if err != nil || resp.Rcode != dns.RcodeServerFailure || !neg {
		t.Fatalf("negative cache: rcode=%v neg=%v err=%v", resp.Rcode, neg, err)
	}
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("negative cache answer was not immediate")
	}
	// Expired entry is not served from the negative cache.
	h.negFail[missKey(failReq)] = time.Now().Add(-time.Second)
	_, _, neg, _, _ = h.exchangeCoalesced(failReq)
	if neg {
		t.Fatal("expired negative entry still served")
	}
}
