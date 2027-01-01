package web

import (
	"encoding/json"
	"testing"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
)

// Round 66: an inconclusive plain-probe round (panel egress
// intermittent live) dropped a verified verdict instantly and
// the label flapped. Round 83 superseded the 2-round cap:
// while the heartbeat is fresh and both plain listeners are
// reported up, inconclusive rounds hold the verified verdict
// (with the cannot-verify warning) indefinitely; without
// that evidence the verdict drops at once.
func TestRound66InconclusiveHoldsVerified(t *testing.T) {
	now := time.Now().Unix()
	prev := plainProbeStored{
		PlainDNSProbe: coredns.PlainDNSProbe{
			UDPOK: true, TCPOK: true,
			UDPRcode: "REFUSED", TCPRcode: "REFUSED",
			CheckedAt: now,
		},
		IP: "206.1.98.26",
	}
	raw, err := json.Marshal(prev)
	if err != nil {
		t.Fatal(err)
	}
	repRaw, err := json.Marshal(plainDNSReport{
		UDPListening: true, TCPListening: true, Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	g := &database.Gateway{
		PlainProbeJSON: string(raw), PlainDNSJSON: string(repRaw),
		LastHeartbeatAt: now,
	}
	for i := 0; i < 3; i++ {
		g.LastHeartbeatAt = now + int64(i*60)
		probe := coredns.PlainDNSProbe{
			UDPInconclusive: true, TCPInconclusive: true,
			CheckedAt: now + int64(i*60), Error: "egress",
		}
		applyPlainProbeVerdict(g, probe, "206.1.98.26")
		stored, ok := gatewayPlainProbe(g)
		if !ok {
			t.Fatalf("round %d: no stored verdict", i)
		}
		if !stored.Verified() || !stored.InconclusiveHeld {
			t.Fatalf("round %d: verified=%v held=%v (streak %d)",
				i, stored.Verified(), stored.InconclusiveHeld,
				stored.FailStreak)
		}
	}
	// No heartbeat/listener evidence: no hold.
	bare := &database.Gateway{PlainProbeJSON: string(raw)}
	applyPlainProbeVerdict(bare, coredns.PlainDNSProbe{
		UDPInconclusive: true, TCPInconclusive: true,
		CheckedAt: now, Error: "egress",
	}, "206.1.98.26")
	stored, _ := gatewayPlainProbe(bare)
	if stored.Verified() {
		t.Fatal("inconclusive held verified without heartbeat evidence")
	}
}
