package nodeagent

import "testing"

// Round 85: on a multi-panel gateway the relay's self-address
// guard read only the top-level cfg.PublicIP, which a panel
// confirmation never updates there (each connection carries
// its own cloned config). A target resolving to the node's
// confirmed public address — or its secondary address — was
// therefore not recognised as self, and the relay could dial
// its own listener in a loop, burning relay slots per turn.
// Every address this node answers on must be in the self set.
func TestRound85SelfAddressesCoverConfirmedAndSecondary(t *testing.T) {
	cfg := &InstanceConfig{
		PublicIP:          "45.33.20.20",
		SecondaryPublicIP: "45.33.20.21",
		BindIP:            "10.0.0.5",
		SecondaryBindIP:   "10.0.0.6",
	}
	conn := &panelConnection{cfg: &InstanceConfig{PublicIP: "45.33.20.20"}}
	conn.setConfirmedAddress("45.33.20.99", "node.example.com")
	a := &Agent{cfg: cfg, connections: []*panelConnection{conn}}

	got := map[string]bool{}
	for _, ip := range a.publicIPsForSelf() {
		got[ip] = true
	}
	for _, want := range []string{
		"45.33.20.20", "45.33.20.21", "45.33.20.99",
		"10.0.0.5", "10.0.0.6",
	} {
		if !got[want] {
			t.Errorf("publicIPsForSelf = %v, missing %s", a.publicIPsForSelf(), want)
		}
	}
}
