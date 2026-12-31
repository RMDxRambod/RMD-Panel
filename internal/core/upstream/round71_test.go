package upstream

import (
	"testing"

	"github.com/miekg/dns"
)

// Round 71: a CNAME-only answer to an A/AAAA question is a real
// answer (CDN shape), not filtered NODATA. It must win races and
// enter the cache like any other usable answer; the CNAME
// target's own address lookup is suspect-checked separately.
func TestRound71CNAMEOnlyNotSuspect(t *testing.T) {
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		m := new(dns.Msg)
		m.SetQuestion("www.example.com.", qtype)
		m.Rcode = dns.RcodeSuccess
		m.Answer = []dns.RR{&dns.CNAME{
			Hdr: dns.RR_Header{Name: "www.example.com.",
				Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
			Target: "cdn.example.net.",
		}}
		if suspectAnswer(m) {
			t.Fatalf("CNAME-only %s answer must not be suspect",
				dns.TypeToString[qtype])
		}
	}
	// Empty NOERROR stays suspect (round 68).
	m := new(dns.Msg)
	m.SetQuestion("www.example.com.", dns.TypeA)
	m.Rcode = dns.RcodeSuccess
	if !suspectAnswer(m) {
		t.Fatal("empty NOERROR for A must stay suspect")
	}
}
