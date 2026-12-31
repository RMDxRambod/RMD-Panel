package web

import (
	"encoding/json"
	"testing"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
)

// Round 66: an inconclusive plain-probe round (panel egress
// intermittent live) dropped a verified verdict instantly and
// the label flapped; verified legs hold through 2
// inconclusive rounds and drop on the 3rd.
func TestRound66InconclusiveHoldsVerified(t *testing.T) {
	prev := plainProbeStored{
		PlainDNSProbe: coredns.PlainDNSProbe{
			UDPOK: true, TCPOK: true,
			UDPRcode: "REFUSED", TCPRcode: "REFUSED",
			CheckedAt: 1000,
		},
		IP: "206.1.98.26",
	}
	raw, err := json.Marshal(prev)
	if err != nil {
		t.Fatal(err)
	}
	g := &database.Gateway{PlainProbeJSON: string(raw)}
	for i, expectOK := range []bool{true, true, false} {
		probe := coredns.PlainDNSProbe{
			UDPInconclusive: true, TCPInconclusive: true,
			CheckedAt: int64(2000 + i), Error: "egress",
		}
		applyPlainProbeVerdict(g, probe, "206.1.98.26")
		stored, ok := gatewayPlainProbe(g)
		if !ok {
			t.Fatalf("round %d: no stored verdict", i)
		}
		if stored.Verified() != expectOK {
			t.Fatalf("round %d: verified=%v want %v (streak %d)",
				i, stored.Verified(), expectOK, stored.FailStreak)
		}
	}
}
