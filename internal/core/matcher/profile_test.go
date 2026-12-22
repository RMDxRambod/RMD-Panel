package matcher

import "testing"

// Per-subscriber profiles are gaming-only: gaming subscribers proxy
// games and never social categories; legacy social/combined profiles
// migrate to gaming; unknown profiles proxy nothing.
func TestMatchForClientProfile(t *testing.T) {
	m := NewMatcher()
	m.SetAllowedPlans(AllPlans)
	m.SetProxyEnabled(true)

	game := "store.steampowered.com"
	social := "discord.com"
	cases := []struct {
		profile, domain string
		want            Action
	}{
		{"gaming", game, ActionProxy},
		{"gaming", social, ActionDirect},
		{"social", game, ActionProxy}, // legacy migrates to gaming
		{"social", social, ActionDirect},
		{"combined", game, ActionProxy}, // legacy migrates to gaming
		{"combined", social, ActionDirect},
		{"bogus", game, ActionDirect},
		{"bogus", social, ActionDirect},
		{"", game, ActionProxy}, // empty legacy profile inherits gaming
		{"", social, ActionDirect},
	}
	for _, tc := range cases {
		if got, _ := m.MatchForClientProfile(tc.domain, tc.profile, nil); got != tc.want {
			t.Errorf("profile %s domain %s = %v, want %v", tc.profile, tc.domain, got, tc.want)
		}
	}

	// A legacy allowed set on the node also collapses to gaming.
	m.SetAllowedPlans([]string{"social"})
	if got, _ := m.MatchForClientProfile(social, "social", nil); got == ActionProxy {
		t.Error("social subscriber proxied discord on legacy allowed set")
	}
	if got, _ := m.MatchForClientProfile(game, "social", nil); got != ActionProxy {
		t.Error("legacy social subscriber did not proxy games as gaming")
	}

	// Locked categories stay locked in every profile, and custom
	// policies cannot widen a profile into social.
	for _, key := range []string{"enable_ai", "enable_dev403", "enable_downloads",
		"enable_platforms_extra", "enable_adblock", "enable_familysafe",
		"enable_discord", "enable_twitch", "enable_kick", "enable_spotify",
		"enable_soundcloud", "enable_google", "enable_social"} {
		if !m.IsLockedPolicy(key) {
			t.Errorf("%s is not locked", key)
		}
		filtered := m.FilterClientPoliciesForPlan("combined", []string{key, "enable_steam"})
		for _, f := range filtered {
			if f == key {
				t.Errorf("locked policy %s survived profile filtering", key)
			}
		}
	}
	if got, _ := m.MatchForClientProfile("steamcontent.com", "gaming",
		[]string{"enable_steam", "enable_downloads"}); got == ActionProxy {
		t.Error("download depot proxied for gaming profile")
	}
	if got, _ := m.MatchForClientProfile(social, "gaming",
		[]string{"enable_discord"}); got == ActionProxy {
		t.Error("discord proxied via custom policy for gaming profile")
	}
}
