package matcher

import "testing"

// Round 64: nat/ice/webrtc labels inside a proxied zone are
// UDP NAT traversal with no relay path; they resolve direct
// like stun/turn.
func TestRound64NATTraversalLabelsDirect(t *testing.T) {
	m := NewMatcher()
	for _, d := range []string{
		"nat.playstation.net",
		"ice-1.roblox.com",
		"webrtc.xboxlive.com",
		"eu-nat.steamserver.net",
	} {
		if rule := mustMatch(t, m, d, ActionDirect); !IsForcedDirectRule(rule) {
			t.Errorf("Match(%q) rule = %q, want forced-direct", d, rule)
		}
	}
	// Label-exact: ordinary names containing the letters stay.
	mustMatch(t, m, "national.playstation.net", ActionProxy)
}
