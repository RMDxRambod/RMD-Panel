package matcher

import "testing"

// Per-subscriber profiles: a gaming subscriber on a gaming+social license
// gets games only, a social subscriber gets social only, combined both,
// and a profile the license lost proxies nothing.
func TestMatchForClientProfile(t *testing.T) {
	m := NewMatcher()
	m.SetAllowedPlans([]string{"gaming", "social"})
	m.SetProxyEnabled(true)

	game := "store.steampowered.com"
	social := "discord.com"
	cases := []struct {
		profile, domain string
		want            Action
	}{
		{"gaming", game, ActionProxy},
		{"gaming", social, ActionDirect},
		{"social", social, ActionProxy},
		{"social", game, ActionDirect},
		{"combined", game, ActionDirect}, // combined not in this license
		{"combined", social, ActionDirect},
		{"bogus", game, ActionDirect},
	}
	for _, tc := range cases {
		if got, _ := m.MatchForClientProfile(tc.domain, tc.profile, nil); got != tc.want {
			t.Errorf("profile %s domain %s = %v, want %v", tc.profile, tc.domain, got, tc.want)
		}
	}

	// License gains combined, loses social: social subscribers stop
	// proxying at once, combined gets both.
	m.SetAllowedPlans([]string{"gaming", "combined"})
	if got, _ := m.MatchForClientProfile(social, "social", nil); got == ActionProxy {
		t.Error("social subscriber still proxies after the license lost social")
	}
	if got, _ := m.MatchForClientProfile(social, "combined", nil); got != ActionProxy {
		t.Error("combined subscriber does not proxy social")
	}
	if got, _ := m.MatchForClientProfile(game, "combined", nil); got != ActionProxy {
		t.Error("combined subscriber does not proxy games")
	}

	// Always-locked categories stay locked in every profile, and custom
	// policies cannot widen a profile.
	for _, key := range []string{"enable_ai", "enable_dev403", "enable_downloads",
		"enable_platforms_extra", "enable_adblock", "enable_familysafe"} {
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
}
