package upstream

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 87 (2): a sinkhole address in the Additional
// section of an SRV/CNAME answer used to win the race and
// enter the cache: suspectAnswer returned false on seeing
// SRV/CNAME in the answer section and never looked at
// Additional, and the strip required a public address in
// the answer section. The private/CGNAT target was handed
// to the client beside a real SRV record.

func round87Msg(t *testing.T, qtype uint16, answer, extra []string) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion("_xmpp-client._tcp.example.net.", qtype)
	m.Response = true
	for _, s := range answer {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	for _, s := range extra {
		rr, err := dns.NewRR(s)
		if err != nil {
			t.Fatal(err)
		}
		m.Extra = append(m.Extra, rr)
	}
	return m
}

func TestRound87AdditionalSinkholeSuspectAndStripped(t *testing.T) {
	srv := "_xmpp-client._tcp.example.net. 300 IN SRV 0 5 5223 chat.example.net."

	// SRV + private Additional: suspect, strip keeps the
	// SRV and drops the blackhole target.
	m := round87Msg(t, dns.TypeSRV, []string{srv},
		[]string{"chat.example.net. 300 IN A 192.168.1.50"})
	if !suspectAnswer(m) {
		t.Fatal("SRV answer with private Additional not suspect")
	}
	if !StripSinkholeAddresses(m) {
		t.Fatal("private Additional not stripped from SRV answer")
	}
	if len(m.Answer) != 1 || len(m.Extra) != 0 {
		t.Fatalf("after strip answer=%v extra=%v, want SRV kept, Additional empty",
			m.Answer, m.Extra)
	}
	if suspectAnswer(m) {
		t.Fatal("stripped SRV answer still suspect")
	}

	// SRV + CGNAT Additional: suspect too.
	m = round87Msg(t, dns.TypeSRV, []string{srv},
		[]string{"chat.example.net. 300 IN A 100.64.0.7"})
	if !suspectAnswer(m) {
		t.Fatal("SRV answer with CGNAT Additional not suspect")
	}

	// SRV + public Additional: real, untouched.
	m = round87Msg(t, dns.TypeSRV, []string{srv},
		[]string{"chat.example.net. 300 IN A 203.0.113.9"})
	if suspectAnswer(m) {
		t.Fatal("SRV answer with public Additional suspect")
	}
	if StripSinkholeAddresses(m) || len(m.Extra) != 1 {
		t.Fatal("public Additional touched")
	}

	// CNAME-only A answer + private Additional: suspect,
	// strip keeps the CNAME.
	m = round87Msg(t, dns.TypeA,
		[]string{"_xmpp-client._tcp.example.net. 300 IN CNAME chat.example.net."},
		[]string{"chat.example.net. 300 IN A 10.0.0.9"})
	if !suspectAnswer(m) {
		t.Fatal("CNAME answer with private Additional not suspect")
	}
	if !StripSinkholeAddresses(m) || len(m.Answer) != 1 || len(m.Extra) != 0 {
		t.Fatalf("CNAME strip wrong: answer=%v extra=%v", m.Answer, m.Extra)
	}

	// Public A + private Additional: suspect (was not).
	m = round87Msg(t, dns.TypeA,
		[]string{"_xmpp-client._tcp.example.net. 300 IN A 203.0.113.9"},
		[]string{"chat.example.net. 300 IN A 172.16.0.9"})
	if !suspectAnswer(m) {
		t.Fatal("public A with private Additional not suspect")
	}

	// Pure sinkhole fallback: untouched consensus answer.
	m = round87Msg(t, dns.TypeA,
		[]string{"_xmpp-client._tcp.example.net. 300 IN A 192.168.1.50"}, nil)
	if StripSinkholeAddresses(m) || len(m.Answer) != 1 {
		t.Fatal("pure-sinkhole fallback touched")
	}
}

// The suspect SRV+private-Additional answer must not win
// the race over a healthy upstream's SRV+public answer.
func TestRound87AdditionalSinkholeLosesRace(t *testing.T) {
	serve := func(extraIP string) string {
		// TCP only: the pool's UDP attempt is refused and
		// its TCP fallback (round 79) carries the answer,
		// which keeps the test honest where UDP loopback
		// is blocked.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(
			func(w dns.ResponseWriter, req *dns.Msg) {
				m := new(dns.Msg)
				m.SetReply(req)
				rr, _ := dns.NewRR("_xmpp-client._tcp.example.net. 300 IN SRV 0 5 5223 chat.example.net.")
				m.Answer = append(m.Answer, rr)
				extra, _ := dns.NewRR("chat.example.net. 300 IN A " + extraIP)
				m.Extra = append(m.Extra, extra)
				_ = w.WriteMsg(m)
			})}
		go func() { _ = srv.ActivateAndServe() }()
		t.Cleanup(func() { _ = srv.Shutdown() })
		return ln.Addr().String()
	}
	filtered := serve("192.168.1.50")
	healthy := serve("203.0.113.9")

	p := newTestPool(t, []string{filtered, healthy}, 2*time.Second, true, "")
	q := new(dns.Msg)
	q.SetQuestion("_xmpp-client._tcp.example.net.", dns.TypeSRV)
	q.RecursionDesired = true
	resp, _, addr, err := p.Exchange(q)
	if err != nil {
		t.Fatalf("Exchange: %v", err)
	}
	if addr != healthy {
		t.Fatalf("suspect Additional answer won the race (addr=%s resp=%v)", addr, resp)
	}
	for _, rr := range resp.Extra {
		if a, ok := rr.(*dns.A); ok && a.A.String() == "192.168.1.50" {
			t.Fatalf("private Additional reached the client: %v", resp.Extra)
		}
	}
}
