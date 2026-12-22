package matcher

import "testing"

// The three subscription plans gate the matcher: gaming = 17 game categories,
// social = the 7 social categories, combined = both. platforms_extra, ai,
// dev403, downloads, adblock and familysafe are locked in every plan, and
// with the proxy switched off nothing proxies.
func TestMatcherAllowedPlans(t *testing.T) {
	if got := len(PlanPolicyKeys(PlanGaming)); got != 17 {
		t.Errorf("gaming keys = %d, want 17", got)
	}
	if got := len(PlanPolicyKeys(PlanSocial)); got != 7 {
		t.Errorf("social keys = %d, want 7", got)
	}
	if got := len(PlanPolicyKeys(PlanCombined)); got != 24 {
		t.Errorf("combined keys = %d, want 24", got)
	}

	cases := []struct {
		plan        string
		active      bool
		gameProxy   bool
		socialProxy bool
	}{
		{PlanGaming, true, true, false},
		{PlanSocial, true, false, true},
		{PlanCombined, true, true, true},
		{PlanGaming, false, false, false},
		{"", true, false, false},
		{"pro", true, false, false},
	}
	for _, tc := range cases {
		m := NewMatcher()
		m.SetAllowedPlan(tc.plan)
		m.SetProxyEnabled(tc.active)
		if action, _ := m.Match("riotgames.com"); (action == ActionProxy) != tc.gameProxy {
			t.Errorf("plan %q active=%v: riotgames.com = %v, gameProxy=%v", tc.plan, tc.active, action, tc.gameProxy)
		}
		if action, _ := m.Match("discord.com"); (action == ActionProxy) != tc.socialProxy {
			t.Errorf("plan %q active=%v: discord.com = %v, socialProxy=%v", tc.plan, tc.active, action, tc.socialProxy)
		}
		// Always-locked categories never proxy, whatever the plan.
		if action, _ := m.Match("chatgpt.com"); action == ActionProxy {
			t.Errorf("plan %q: chatgpt.com (ai) proxied, want locked", tc.plan)
		}
		for _, key := range []string{"enable_platforms_extra", "enable_ai", "enable_dev403", "enable_downloads", "enable_adblock", "enable_familysafe"} {
			if !m.IsLockedPolicy(key) {
				t.Errorf("plan %q: %s not locked", tc.plan, key)
			}
			if m.SetRuleEnabled(key, true) {
				t.Errorf("plan %q: SetRuleEnabled(%s) accepted", tc.plan, key)
			}
		}
	}

	// Plan change applies immediately and preserves operator toggles.
	m := NewMatcher()
	m.SetAllowedPlan(PlanGaming)
	m.SetProxyEnabled(true)
	m.SetRuleEnabled("enable_discord", true) // locked now; must not poison
	m.SetAllowedPlan(PlanCombined)
	if action, _ := m.Match("discord.com"); action != ActionProxy {
		t.Errorf("after upgrade to combined discord.com = %v, want PROXY", action)
	}
	m.SetAllowedPlan(PlanSocial)
	if action, _ := m.Match("riotgames.com"); action == ActionProxy {
		t.Errorf("after downgrade to social riotgames.com proxied, want DIRECT")
	}
	if action, _ := m.Match("spotify.com"); action != ActionProxy {
		t.Errorf("social plan spotify.com = %v, want PROXY", action)
	}

	// Per-client policies outside the plan are filtered out.
	m.SetAllowedPlan(PlanGaming)
	got := m.FilterClientPolicies([]string{"enable_riot", "enable_discord", "enable_ai"})
	if len(got) != 1 || got[0] != "enable_riot" {
		t.Errorf("FilterClientPolicies = %v, want [enable_riot]", got)
	}
}

// Custom proxied domains and static records are locked: they can never
// proxy a locked category, an arbitrary domain, or pin a record.
func TestMatcherCustomDomainBypassLocked(t *testing.T) {
	for _, plan := range []string{PlanGaming, PlanSocial, PlanCombined} {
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
		if ip, ok := m.GetCustomRecord("discord.com"); ok {
			t.Errorf("plan %s: custom record = %q, want locked empty", plan, ip)
		}
		// Blocked/direct still work: they only remove traffic from the proxy.
		if action, _ := m.Match("ads.example.com"); action != ActionBlock {
			t.Errorf("plan %s: custom blocked = %v, want BLOCK", plan, action)
		}
	}
	// In gaming, discord must stay DIRECT even via custom list.
	m := NewMatcher()
	m.SetAllowedPlan(PlanGaming)
	m.SetProxyEnabled(true)
	m.SetCustomRules([]string{"discord.com"}, nil, nil, nil)
	if action, _ := m.Match("discord.com"); action == ActionProxy {
		t.Error("gaming: discord.com proxied via custom list")
	}
}
