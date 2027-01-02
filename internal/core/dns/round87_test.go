package dns

import (
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"whiteprivatedns/internal/core/cache"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/upstream"
)

// Round 87 (2): an SRV answer whose Additional carries a
// private target address is served stripped (SRV kept,
// blackhole target dropped) and never enters the cache --
// the strip used to run only on answers already judged
// suspect, which this shape never was, and the cache gate
// re-judged the cleaned remainder as trustworthy. Custom
// Direct keeps its exemption: the operator pointed the
// name at a private address on purpose, so the answer is
// served and cached untouched.
func TestRound87SRVAdditionalSinkholeNotCachedCustomDirectExempt(t *testing.T) {
	var hits atomic.Int64
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(
		func(w dns.ResponseWriter, req *dns.Msg) {
			hits.Add(1)
			m := new(dns.Msg)
			m.SetReply(req)
			rr, _ := dns.NewRR("_xmpp-client._tcp.example.net. 300 IN SRV 0 5 5223 chat.example.net.")
			m.Answer = append(m.Answer, rr)
			extra, _ := dns.NewRR("chat.example.net. 300 IN A 192.168.1.50")
			m.Extra = append(m.Extra, extra)
			_ = w.WriteMsg(m)
		})}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })

	ask := func(h *Handler) *dns.Msg {
		req := new(dns.Msg)
		req.SetQuestion("_xmpp-client._tcp.example.net.", dns.TypeSRV)
		req.RecursionDesired = true
		return h.ProcessQuery(req, "203.0.113.5", "UDP")
	}
	hasPrivateExtra := func(resp *dns.Msg) bool {
		for _, rr := range resp.Extra {
			if a, ok := rr.(*dns.A); ok && a.A.String() == "192.168.1.50" {
				return true
			}
		}
		return false
	}

	// Plain direct: stripped, and a second query goes
	// upstream again because nothing was cached.
	c := cache.NewCache(1000, 60, 3600)
	defer c.Close()
	pool := upstream.NewUpstreamPool([]string{ln.Addr().String()},
		2*time.Second, false, "")
	h := NewHandler(&dummyAccess{}, c, matcher.NewMatcher(), pool, nil, "198.51.100.1")
	resp := ask(h)
	if len(resp.Answer) != 1 {
		t.Fatalf("SRV answer lost: %v", resp.Answer)
	}
	if hasPrivateExtra(resp) {
		t.Fatalf("private Additional reached the client: %v", resp.Extra)
	}
	_ = ask(h)
	if got := hits.Load(); got != 2 {
		t.Fatalf("upstream hits = %d, want 2 (suspect-origin answer must not be cached)", got)
	}

	// Custom Direct: private Additional served untouched
	// and cached, exactly as the operator configured.
	c2 := cache.NewCache(1000, 60, 3600)
	defer c2.Close()
	m := matcher.NewMatcher()
	m.SetCustomRules(nil, nil, []string{"example.net"}, nil)
	h2 := NewHandler(&dummyAccess{}, c2, m, pool, nil, "198.51.100.1")
	before := hits.Load()
	resp = ask(h2)
	if !hasPrivateExtra(resp) {
		t.Fatalf("custom-direct private Additional stripped: %v", resp.Extra)
	}
	resp = ask(h2)
	if !hasPrivateExtra(resp) {
		t.Fatalf("custom-direct cached answer lost private Additional: %v", resp.Extra)
	}
	if got := hits.Load() - before; got != 1 {
		t.Fatalf("custom-direct upstream hits = %d, want 1 (second answer from cache)", got)
	}
}
