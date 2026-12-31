package upstream

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Round 68: filtered NODATA (NOERROR, no address for an A
// question) won the race and was cached; a dead upstream
// kept its seeded 12ms and launched first on every miss.
func TestRound68SuspectNODATA(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("example.com.", dns.TypeA)
	m.Rcode = dns.RcodeSuccess
	if !suspectAnswer(m) {
		t.Fatal("empty NOERROR for A must be suspect")
	}
	m.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA,
			Class: dns.ClassINET, Ttl: 60},
		A: net.ParseIP("45.33.20.20"),
	}}
	if suspectAnswer(m) {
		t.Fatal("real A answer must not be suspect")
	}
}

func TestRound68DeadUpstreamDemoted(t *testing.T) {
	p := NewUpstreamPool(
		[]string{"10.0.0.1:53", "10.0.0.2:53"}, time.Second, false, "")
	for i := 0; i < 50; i++ {
		p.recordStat("10.0.0.1:53", 2*time.Second, false)
		p.recordStat("10.0.0.2:53", 60*time.Millisecond, true)
	}
	ordered := p.orderByLatency([]string{"10.0.0.1:53", "10.0.0.2:53"})
	if ordered[0] != "10.0.0.2:53" {
		t.Fatalf("dead upstream still first: %v", ordered)
	}
}
