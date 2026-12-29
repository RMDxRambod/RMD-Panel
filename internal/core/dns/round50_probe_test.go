package dns

import "testing"

// Round 50: hard (non-network) failure drops ready at once;
// network-class failure keeps the two-round hysteresis.
func TestRound50HardFailureDropsReadyImmediately(t *testing.T) {
	prev := TransportProbe{Hostname: "dns.node.example", DoHOK: true}
	next := TransportProbe{Hostname: "dns.node.example"}
	got := mergeProbeHysteresis(prev, next, false, true)
	if got.DoHOK {
		t.Fatalf("hard failure held ready: %+v", got)
	}
}
