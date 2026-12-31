package matcher

import "testing"

// Round 47 live evidence: a PS5 on the subscriber's line reported
// Obtain IP / Internet / Sign-in Successful but NAT Type Failed with
// "Can't connect to the server within the time limit", HTTPS traffic
// flowed through the relay and no game would start; a PS4 could not
// set a profile picture and PSN dropped with CE-34861-2.
//
// Cause: PresetPlayStation wildcards *.playstation.net, so the STUN
// hosts the NAT test binds against (us.np.stun.playstation.net shape,
// UDP 3478/3479) answered with the node address, where nothing listens
// on UDP. These tests pin the split: NAT/test/push names direct,
// account/profile/store HTTPS proxied, and (round 48) the package
// tree proxied too — the downloads veto's direct leg stalled console
// downloads on subscriber lines.

func TestPlayStationNATPlaneIsForcedDirect(t *testing.T) {
	m := NewMatcher()

	for _, d := range []string{
		"us.np.stun.playstation.net", // documented regional STUN shape
		"eu.np.stun.playstation.net",
		"np.stun.playstation.net",
		"stun.playstation.net",
		"ena.net.playstation.net",          // connection-test hosts
		"get.net.playstation.net",          //
		"post.net.playstation.net",         // round 70: upload leg, same leg as ena/get
		"communication.playstation.net",    // round 71: binary push/presence plane, relay cannot carry it
		"np.communication.playstation.net", // round 71: same subtree
		"ns.exitgames.com",                 // Photon nameserver (Stumble Guys UDP)
		"app.photonengine.io",              // Photon Cloud UDP plane
	} {
		t.Run(d, func(t *testing.T) {
			if rule := mustMatch(t, m, d, ActionDirect); rule != RuleRealtimeDirect {
				t.Errorf("rule = %q, want %q", rule, RuleRealtimeDirect)
			}
			// A subscriber who selected PlayStation gets the same
			// answer: the guard is not an opt-in category.
			mustMatchClient(t, m, d, []string{"enable_playstation"}, ActionDirect)
		})
	}

	// Not a switch, and survives the dashboard save path.
	m.SetRuleEnabled(RuleRealtimeDirect, false)
	mustMatch(t, m, "us.np.stun.playstation.net", ActionDirect)
	m.SetCustomRules(nil, nil, nil, nil)
	mustMatch(t, m, "us.np.stun.playstation.net", ActionDirect)
}

func TestPlayStationAccountPlaneStaysProxied(t *testing.T) {
	m := NewMatcher()

	// Sign-in, profile, avatar and store are HTTPS with SNI: relaying
	// them is the product. Forcing any of these direct to "fix NAT"
	// re-blocks exactly what a sanctioned-region subscriber bought.
	for _, d := range []string{
		"auth.np.ac.playstation.net",
		"account.np.ac.playstation.net",
		"us-prof.np.community.playstation.net", // profile API
		"static-resource.np.community.playstation.net",
		"image.api.playstation.com", // avatar/store images
		"store.playstation.com",
		"my.playstation.com",
		"auth.api.sonyentertainmentnetwork.com",
		"ca.account.sony.com", // account/profile editing
		"account.sony.com",
		"my.account.sony.com",           // profile-picture upload
		"www.account.sony.com",          //
		"resource.cim.account.sony.com", //
	} {
		t.Run(d, func(t *testing.T) {
			mustMatch(t, m, d, ActionProxy)
			mustMatchClient(t, m, d, []string{"enable_playstation"}, ActionProxy)
		})
	}
}

func TestPlayStationDownloadTreeStaysProxied(t *testing.T) {
	m := NewMatcher()

	// Round 55: bulk packages/speed-test go direct by default
	// (same-line A/B: 23.3 kbps relayed vs 4.6 Mbps direct).
	mustMatch(t, m, "gs2.ww.prod.dl.playstation.net", ActionDirect)
	mustMatch(t, m, "gst.prod.dl.playstation.net", ActionDirect)
	mustMatch(t, m, "dl.playstation.net", ActionDirect)
	mustMatchClient(t, m, "gs2.ww.prod.dl.playstation.net", []string{"enable_playstation"}, ActionDirect)

	// Profile/avatar resources and uploads inside the same tree
	// stay proxied, or setting a profile picture fails on the direct
	// leg while sign-in through the relay works.
	for _, d := range []string{
		"psn-rsc.prod.dl.playstation.net",
		"upload.dl.playstation.net",
		"a.upload.dl.playstation.net",
	} {
		t.Run(d, func(t *testing.T) {
			mustMatch(t, m, d, ActionProxy)
			mustMatchClient(t, m, d, []string{"enable_playstation"}, ActionProxy)
		})
	}

	// With PlayStation unselected the same hosts are direct like
	// everything else: proxied by the preset, not by an exemption
	// that creates a claim of its own.
	mustMatchClient(t, m, "a.upload.dl.playstation.net", []string{"enable_steam"}, ActionDirect)
	mustMatchClient(t, m, "gs2.ww.prod.dl.playstation.net", []string{"enable_steam"}, ActionDirect)
}

// The STUN/TURN label guard generalises the PlayStation fix to every
// preset zone, including publishers nobody has enumerated yet.
func TestNATTraversalLabelsAreForcedDirectEverywhere(t *testing.T) {
	m := NewMatcher()

	for _, d := range []string{
		"stun.xboxlive.com",     // inside the Xbox wildcard
		"turn.epicgames.com",    // inside the Epic wildcard
		"stun1.steamserver.net", // numbered host
		"eu-stun.demonware.net", // hyphenated suffix
		"stun-eu.ubi.com",       // hyphenated prefix
		"_stun._udp.ea.com",     // SRV form
		"_turn._udp.riotgames.com",
	} {
		t.Run(d, func(t *testing.T) {
			if rule := mustMatch(t, m, d, ActionDirect); rule != RuleRealtimeDirect {
				t.Errorf("rule = %q, want %q", rule, RuleRealtimeDirect)
			}
		})
	}

	// Label-exact: names that merely contain the letters stay proxied.
	for _, d := range []string{
		"stunning.playstation.com",
		"return.epicgames.com",
		"turnstile.riotgames.com",
	} {
		t.Run(d, func(t *testing.T) { mustMatch(t, m, d, ActionProxy) })
	}

	// An operator block still outranks the guard.
	m.SetCustomRules(nil, []string{"stun.xboxlive.com"}, nil, nil)
	mustMatch(t, m, "stun.xboxlive.com", ActionBlock)
}

// Raw-TCP game/session hosts inside wildcarded zones: the port is not
// bound and the framing carries no SNI, so proxying them blackholes
// the session while the HTTPS names beside them work.
func TestUnproxyableGameSessionHostsAreForcedDirect(t *testing.T) {
	m := NewMatcher()

	for _, d := range []string{
		"game.brawlstarsgame.com", // Supercell TCP 9339
		"game.clashofclans.com",   //
		"gamea.clashofclans.com",  //
		"game.clashroyaleapp.com", //
		"gosredirector.ea.com",    // EA Blaze TCP 42127
		"spring18.gosredirector.ea.com",
		"us.actual.battle.net", // Battle.net session TCP 1119
		"eu.actual.battle.net", //
	} {
		t.Run(d, func(t *testing.T) {
			if rule := mustMatch(t, m, d, ActionDirect); rule != RuleUnproxyableDirect {
				t.Errorf("rule = %q, want %q", rule, RuleUnproxyableDirect)
			}
		})
	}

	// The HTTPS planes beside them stay proxied.
	for _, d := range []string{
		"service.supercell.net",
		"id.supercell.com",
		"accounts.ea.com",
		"account.battle.net",
	} {
		t.Run(d, func(t *testing.T) { mustMatch(t, m, d, ActionProxy) })
	}
}
