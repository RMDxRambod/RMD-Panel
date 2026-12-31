package dns

import (
	"fmt"
	"testing"

	"github.com/miekg/dns"
)

// Round 71 (live PS5: NAT 3, router without IP fragmentation,
// games not entering): an oversized UDP answer must shed its
// additional/authority sections before resorting to TC=1,
// because a console stub may never retry over TCP.
func TestRound71FitUDPResponse(t *testing.T) {
	mk := func() *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion("game.example.", dns.TypeA)
		m.SetEdns0(1232, false)
		rr, err := dns.NewRR("game.example. 60 IN A 203.0.113.9")
		if err != nil {
			t.Fatal(err)
		}
		m.Answer = []dns.RR{rr}
		for i := 0; i < 40; i++ {
			extra, err := dns.NewRR(fmt.Sprintf(
				"host%d.example. 60 IN A 203.0.113.%d", i, i+1))
			if err != nil {
				t.Fatal(err)
			}
			m.Extra = append(m.Extra, extra)
		}
		ns, err := dns.NewRR("example. 60 IN NS ns1.example.")
		if err != nil {
			t.Fatal(err)
		}
		m.Ns = []dns.RR{ns}
		return m
	}

	m := mk()
	if m.Len() <= 512 {
		t.Fatalf("fixture too small: %d bytes", m.Len())
	}
	fitUDPResponse(m, 512)
	if m.Len() > 512 {
		t.Fatalf("fitted response %d bytes > 512", m.Len())
	}
	if m.Truncated {
		t.Fatal("TC set although shedding sections made it fit")
	}
	if len(m.Answer) != 1 {
		t.Fatalf("answer section damaged: %v", m.Answer)
	}
	if m.IsEdns0() == nil {
		t.Fatal("OPT record dropped with the additional section")
	}

	// An answer section that itself cannot fit still gets
	// honest TC truncation.
	big := new(dns.Msg)
	big.SetQuestion("game.example.", dns.TypeTXT)
	for i := 0; i < 40; i++ {
		rr, err := dns.NewRR(fmt.Sprintf(
			`game.example. 60 IN TXT "padding-padding-padding-%d"`, i))
		if err != nil {
			t.Fatal(err)
		}
		big.Answer = append(big.Answer, rr)
	}
	fitUDPResponse(big, 512)
	if !big.Truncated {
		t.Fatal("oversized answer section must truncate with TC")
	}
	if big.Len() > 512 {
		t.Fatalf("truncated response %d bytes > 512", big.Len())
	}
}
