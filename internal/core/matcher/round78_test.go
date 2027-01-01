package matcher

import "testing"

// Round 78: nat/ice/webrtc labels are forced-direct only
// inside a zone a proxy preset claims. Outside a preset they
// are ordinary relayable hosts (ice./webrtc. HTTPS/WSS
// signalling, nat. account APIs) and keep their normal
// verdict -- no forced-direct label, and none of what rides
// it. stun/turn and the SRV "_base" forms stay forced-direct
// in any zone: they name a UDP service wherever they appear.
func TestRound78WeakNATLabelsOnlyInsidePreset(t *testing.T) {
	m := NewMatcher()

	// Weak labels outside every preset: plain direct, NOT
	// the forced-direct rule.
	for _, d := range []string{
		"ice.example.com",
		"nat.example.org",
		"webrtc.example.net",
		"ice-1.example.com",
		"eu-webrtc.example.com",
	} {
		if rule := mustMatch(t, m, d, ActionDirect); IsForcedDirectRule(rule) {
			t.Errorf("Match(%q) rule = %q, want ordinary direct outside a preset", d, rule)
		}
	}

	// Weak labels inside a proxied preset zone: still
	// forced-direct (the round-64 cases, unchanged).
	for _, d := range []string{
		"nat.playstation.net",
		"ice-1.roblox.com",
		"webrtc.xboxlive.com",
		"eu-nat.steamserver.net",
	} {
		if rule := mustMatch(t, m, d, ActionDirect); !IsForcedDirectRule(rule) {
			t.Errorf("Match(%q) rule = %q, want forced-direct inside a preset", d, rule)
		}
	}

	// Strong labels anywhere: stun/turn plain, numbered,
	// hyphenated, and every SRV form stay forced-direct
	// even outside a preset zone.
	for _, d := range []string{
		"stun.example.com",
		"turn1.example.com",
		"eu-stun.example.net",
		"_stun._udp.example.com",
		"_turn._udp.example.com",
		"_webrtc._udp.example.com",
	} {
		if rule := mustMatch(t, m, d, ActionDirect); !IsForcedDirectRule(rule) {
			t.Errorf("Match(%q) rule = %q, want forced-direct anywhere", d, rule)
		}
	}

	// Label-exactness is unchanged.
	mustMatch(t, m, "national.playstation.net", ActionProxy)
	mustMatch(t, m, "stunning.example.com", ActionDirect)
}
