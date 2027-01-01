package dns

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// Round 83: the REFUSED EDE text must not leak the product
// brand to an unregistered querier.
func TestRound83ProhibitedEDENoBrand(t *testing.T) {
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	req.SetEdns0(1232, false)
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeRefused)
	AttachProhibitedEDE(resp, req)
	opt := resp.IsEdns0()
	if opt == nil {
		t.Fatal("no OPT on REFUSED reply")
	}
	found := false
	for _, o := range opt.Option {
		if ede, ok := o.(*dns.EDNS0_EDE); ok {
			found = true
			if strings.Contains(strings.ToLower(ede.ExtraText),
				"whiteprivatedns") {
				t.Fatalf("EDE leaks brand: %q", ede.ExtraText)
			}
		}
	}
	if !found {
		t.Fatal("no EDE option attached")
	}
}

// Round 83: CheckedAt is the probe completion stamp, set on
// every return path (including the inconclusive early one).
func TestRound83PlainProbeCheckedAtStamped(t *testing.T) {
	probe := ProbePlainDNSExternal(t.Context(), "192.0.2.1", 53)
	if probe.CheckedAt <= 0 {
		t.Fatalf("checked_at not stamped: %+v", probe)
	}
}
