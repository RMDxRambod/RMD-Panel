package matcher

import "testing"

// Roblox split, live report: "Roblox didn't go either" while the web
// and login plane worked through the relay.
//
// Roblox documents the experience itself as UDP 49152-65535 and the
// website/launch plane as HTTP/HTTPS to a named domain list
// (roblox.com, rbxcdn.com and the Arkose captcha hosts). The join
// script hands the client its game endpoint under
// *.qdmux.roblox.com — <token>-<machine>-<port>.<edge>.qdmux.roblox.com
// — and the client speaks QUIC/WebTransport (UDP) to that name.
// PresetRoblox wildcards *.roblox.com, so without a forced-direct
// entry the qdmux name answered with the node address: login, APIs
// and assets (HTTPS/SNI) flowed, and the game session's UDP went to
// an address where nothing listens. That is the whole failure shape.
//
// These tests pin the split: qdmux and STUN/TURN names direct,
// login/web/API/CDN/captcha HTTPS proxied.
func TestRobloxGamePlaneIsForcedDirect(t *testing.T) {
	m := NewMatcher()

	for _, d := range []string{
		// The game endpoint shape from the join script: hex token,
		// machine and port in one label, edge VIP in the next.
		"0123456789abcdef0123456789abcdef-80741011-c001.80741012.qdmux.roblox.com",
		"edge.qdmux.roblox.com",
		"qdmux.roblox.com",
		// Voice WebRTC NAT traversal under the same wildcard zone.
		"stun.roblox.com",
		"turn.roblox.com",
	} {
		t.Run(d, func(t *testing.T) {
			if rule := mustMatch(t, m, d, ActionDirect); rule != RuleRealtimeDirect {
				t.Errorf("rule = %q, want %q", rule, RuleRealtimeDirect)
			}
			// A subscriber who selected Roblox gets the same
			// answer: the guard is not an opt-in category.
			mustMatchClient(t, m, d, []string{"enable_roblox"}, ActionDirect)
		})
	}

	// Not a switch, and survives the dashboard save path.
	m.SetRuleEnabled(RuleRealtimeDirect, false)
	mustMatch(t, m, "edge.qdmux.roblox.com", ActionDirect)
	m.SetCustomRules(nil, nil, nil, nil)
	mustMatch(t, m, "edge.qdmux.roblox.com", ActionDirect)
}

func TestRobloxAccountPlaneStaysProxied(t *testing.T) {
	m := NewMatcher()

	// Login, web, API, join signalling, assets and captcha are
	// HTTPS with SNI — relaying them is the product. Roblox's own
	// education-network list names these hosts (plus the Arkose
	// pair, which lives outside every roblox.com/rbxcdn.com zone
	// and was missing from the preset entirely, so the login
	// captcha went direct).
	for _, d := range []string{
		"www.roblox.com",
		"auth.roblox.com",
		"apis.roblox.com",
		"gamejoin.roblox.com", // join signalling; the UDP endpoint it returns is qdmux/literal IP
		"games.roblox.com",
		"assetgame.roblox.com",
		"assetdelivery.roblox.com",
		"clientsettingscdn.roblox.com",
		"versioncompatibility.api.roblox.com",
		"captcha.roblox.com",
		"cdn.arkoselabs.com",        // Arkose captcha script
		"roblox-api.arkoselabs.com", // Arkose captcha API
		"js.rbxcdn.com",
		"static.rbxcdn.com",
		"c0.rbxcdn.com", // per-play asset CDN
	} {
		t.Run(d, func(t *testing.T) {
			mustMatch(t, m, d, ActionProxy)
			mustMatchClient(t, m, d, []string{"enable_roblox"}, ActionProxy)
		})
	}
}
