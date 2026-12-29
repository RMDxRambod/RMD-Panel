package dns

import "testing"

// Round 50: a definite refused verdict is not network-class,
// so mergeProbeHysteresis drops a previous ready at once
// instead of advertising a refusing port for two more rounds.
func TestRound50RefusedDropsReadyImmediately(t *testing.T) {
	prev := TransportProbe{Hostname: "dns.node.example", DoHOK: true}
	next := TransportProbe{Hostname: "dns.node.example"}
	got := mergeProbeHysteresis(prev, next, false, true)
	if got.DoHOK {
		t.Fatalf("refused/hard failure held ready: %+v", got)
	}
}
