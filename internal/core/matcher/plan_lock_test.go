package matcher

import "testing"

// Gaming-only: the only plan is gaming (17 game categories). The seven
// social categories (Discord/Twitch/Kick/Spotify/SoundCloud/Google/
// Social) are always locked, as are platforms_extra, ai, dev403,
// downloads, adblock and familysafe. Legacy social/combined values
// migrate to gaming and never unlock a social category.
func TestMatcherGamingOnlyPlans(t *testing.T) {
	if len(AllPlans) != 1 || AllPlans[0] != PlanGaming {
		t.Fatalf("AllPlans = %v, want [gaming]", AllPlans)
	}
	if got := len(PlanPolicyKeys(PlanGaming)); got != 17 {
		t.Errorf("gaming keys = %d, want 17", got)
	}
	// Legacy plans normalize to the gaming key set, never to social keys.
	for _, legacy := range []string{"social", "combined"} {
		keys := PlanPolicyKeys(legacy)
		if len(keys) != 17 {
			t.Errorf("PlanPolicyKeys(%q) = %d keys, want 17 gaming keys", legacy, len(keys))
		}
		for _, k := range keys {
			if IsSocialPolicy(k) {
				t.Errorf("PlanPolicyKeys(%q) contains social key %s", legacy, k)
			}
		}
	}

	socialDomains := map[string]string{
		"enable_discord":    "discord.com",
		"enable_twitch":     "twitch.tv",
		"enable_kick":       "kick.com",
		"enable_spotify":    "spotify.com",
		"enable_soundcloud": "soundcloud.com",
		"enable_google":     "www.google.com",
		"enable_social":     "instagram.com",
	}
	cases := []struct {
		plan      string
		active    bool
		gameProxy bool
	}{
		{PlanGaming, true, true},
		{"social", true, true},   // legacy migrates to gaming
		{"combined", true, true}, // legacy migrates to gaming
		{PlanGaming, false, false},
		{"", true, false},
		{"pro", true, false},
	}
	for _, tc := range cases {
		m := NewMatcher()
		m.SetAllowedPlan(tc.plan)
		m.SetProxyEnabled(tc.active)
		if action, _ := m.Match("riotgames.com"); (action == ActionProxy) != tc.gameProxy {
			t.Errorf("plan %q active=%v: riotgames.com = %v, gameProxy=%v", tc.plan, tc.active, action, tc.gameProxy)
		}
		for key, domain := range socialDomains {
			if action, _ := m.Match(domain); action == ActionProxy {
				t.Errorf("plan %q: %s (%s) proxied, want always locked DIRECT", tc.plan, domain, key)
			}
			if !m.IsLockedPolicy(key) {
				t.Errorf("plan %q: %s not locked", tc.plan, key)
			}
			if m.SetRuleEnabled(key, true) {
				t.Errorf("plan %q: SetRuleEnabled(%s) accepted", tc.plan, key)
			}
			if m.IsRuleEnabled(key) {
				t.Errorf("plan %q: IsRuleEnabled(%s) = true, want locked off", tc.plan, key)
			}
		}
		for _, key := range []string{"enable_platforms_extra", "enable_ai", "enable_dev403", "enable_downloads", "enable_adblock", "enable_familysafe"} {
			if !m.IsLockedPolicy(key) {
				t.Errorf("plan %q: %s not locked", tc.plan, key)
			}
			if m.SetRuleEnabled(key, true) {
				t.Errorf("plan %q: SetRuleEnabled(%s) accepted", tc.plan, key)
			}
		}
		if action, _ := m.Match("chatgpt.com"); action == ActionProxy {
			t.Errorf("plan %q: chatgpt.com (ai) proxied, want locked", tc.plan)
		}
	}

	// Allowed-plan sets with only legacy values collapse to gaming.
	m := NewMatcher()
	m.SetAllowedPlans([]string{"social", "combined"})
	m.SetProxyEnabled(true)
	if got, _ := m.AllowedPlans(); len(got) != 1 || got[0] != PlanGaming {
		t.Errorf("AllowedPlans after legacy set = %v, want [gaming]", got)
	}
	if action, _ := m.Match("discord.com"); action == ActionProxy {
		t.Error("legacy allowed set proxied discord.com")
	}
	if action, _ := m.Match("riotgames.com"); action != ActionProxy {
		t.Error("legacy allowed set did not proxy riotgames.com as gaming")
	}

	// Per-client policies outside gaming are filtered out.
	got := m.FilterClientPolicies([]string{"enable_riot", "enable_discord", "enable_ai"})
	if len(got) != 1 || got[0] != "enable_riot" {
		t.Errorf("FilterClientPolicies = %v, want [enable_riot]", got)
	}
}

// Legacy stored plan values migrate safely to gaming; unknown values
// never gain access.
func TestLegacyPlanMigration(t *testing.T) {
	for in, want := range map[string]string{
		"gaming": "gaming", "social": "gaming", "combined": "gaming",
		"": "", "pro": "", "SOCIAL": "gaming",
	} {
		if got := NormalizePlan(in); got != want {
			t.Errorf("NormalizePlan(%q) = %q, want %q", in, got, want)
		}
	}
	if got := NormalizePlans([]string{"social", "combined"}); len(got) != 1 || got[0] != "gaming" {
		t.Errorf("NormalizePlans([social combined]) = %v, want [gaming]", got)
	}
	if got := NormalizePlans([]string{"pro"}); len(got) != 0 {
		t.Errorf("NormalizePlans([pro]) = %v, want []", got)
	}
	if !IsLegacyPlan("social") || !IsLegacyPlan("combined") || IsLegacyPlan("gaming") {
		t.Error("IsLegacyPlan misclassifies plan values")
	}
	defs := DefaultPlanDefinitions()
	if len(defs) != 1 {
		t.Fatalf("DefaultPlanDefinitions = %v, want only gaming", defs)
	}
	if _, ok := defs[PlanGaming]; !ok {
		t.Errorf("DefaultPlanDefinitions missing gaming: %v", defs)
	}
}

// Custom proxied domains and static records are locked: they can never
// proxy a locked (including social) category, an arbitrary domain, or
// pin a record — under gaming or a migrated legacy plan alike.
func TestMatcherCustomDomainBypassLocked(t *testing.T) {
	for _, plan := range []string{PlanGaming, "social", "combined"} {
		m := NewMatcher()
		m.SetAllowedPlan(plan)
		m.SetProxyEnabled(true)
		m.SetCustomRules(
			[]string{"discord.com", "riotgames.com", "anything.example.com", "*.example.org"},
			[]string{"ads.example.com"},
			[]string{"intranet.example.test"},
			map[string]string{"discord.com": "203.0.113.9", "riotgames.com": "203.0.113.10"},
		)
		if action, _ := m.Match("anything.example.com"); action == ActionProxy {
			t.Errorf("plan %s: custom domain proxied", plan)
		}
		if action, _ := m.Match("sub.example.org"); action == ActionProxy {
			t.Errorf("plan %s: custom wildcard proxied", plan)
		}
		if action, _ := m.Match("discord.com"); action == ActionProxy {
			t.Errorf("plan %s: discord.com proxied via custom list", plan)
		}
		if ip, ok := m.GetCustomRecord("discord.com"); ok {
			t.Errorf("plan %s: custom record = %q, want locked empty", plan, ip)
		}
		if action, _ := m.Match("ads.example.com"); action != ActionBlock {
			t.Errorf("plan %s: custom blocked = %v, want BLOCK", plan, action)
		}
	}
}
