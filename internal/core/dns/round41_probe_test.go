package dns

import (
	"context"
	"strings"
	"testing"
)

// Round 41: DoH 8443 has no valid same-port control (round 40)
// but is still a standard transport port, so the split-horizon
// fallback to the node's verified public IP must still be
// dialled there (host-panel parity). Conflating the two
// silently disabled the fallback for every 8443 node.
func TestRound41DoH8443SplitHorizonFallbackDialled(t *testing.T) {
	r34SplitLookup(t)
	r34StubLegs(t, nil, nil)
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 0, 8443, r34NodeIP)
	if p.DoHOK || !p.DoHInconclusive {
		t.Fatalf("fallback success must be unverified, not ok: %+v", p)
	}
	for _, want := range []string{"via " + r34NodeIP, "split-horizon"} {
		if !strings.Contains(p.Error, want) {
			t.Fatalf("error %q missing %q", p.Error, want)
		}
	}
}
