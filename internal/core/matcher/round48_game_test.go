package matcher

import "testing"

// Round 48: the downloads veto no longer covers PlayStation's package
// tree or Roblox's client bootstrap. On subscriber lines the direct
// leg to both is throttled or unreachable, so console downloads
// stalled and the Roblox launcher never came up while sign-in through
// the relay worked. Both trees stay proxied under their game presets;
// the rest of the veto (Steam depots and friends) is untouched.
func TestRound48PlayStationAndRobloxDownloadsStayProxied(t *testing.T) {
	m := NewMatcher()

	// Round 55: PlayStation bulk tree is vetoed again (direct
	// by default); Roblox setup stays proxied.
	for _, d := range []string{
		"dl.playstation.net",
		"gs2.ww.prod.dl.playstation.net",
		"gst.prod.dl.playstation.net",
		"psn.dl.playstation.net",
	} {
		t.Run(d, func(t *testing.T) { mustMatch(t, m, d, ActionDirect) })
	}
	for _, d := range []string{
		"setup.rbxcdn.com",
		"version.setup.rbxcdn.com",
	} {
		t.Run(d, func(t *testing.T) { mustMatch(t, m, d, ActionProxy) })
	}
	mustMatchClient(t, m, "gs2.ww.prod.dl.playstation.net", []string{"enable_playstation"}, ActionDirect)
	mustMatchClient(t, m, "setup.rbxcdn.com", []string{"enable_roblox"}, ActionProxy)

	// Proxied by their presets, not unconditionally: a client who did
	// not select the game still resolves them direct.
	mustMatchClient(t, m, "gs2.ww.prod.dl.playstation.net", []string{"enable_steam"}, ActionDirect)
	mustMatchClient(t, m, "setup.rbxcdn.com", []string{"enable_steam"}, ActionDirect)

	// Roblox setup may not creep back into the veto set.
	for _, d := range PresetDownloads {
		switch normalizeDomain(d) {
		case "setup.rbxcdn.com", "*.setup.rbxcdn.com":
			t.Errorf("PresetDownloads contains %q again; round 48 removed it on live evidence", d)
		}
	}

	// The veto itself still works for the trees it keeps.
	if rule := mustMatch(t, m, "steamcontent.com", ActionDirect); rule != RuleDownloads {
		t.Errorf("steamcontent.com rule = %q, want %q", rule, RuleDownloads)
	}
}
