package matcher

import "testing"

// Panel-synced plan definitions are gaming-only: a synced gaming subset
// replaces the default, legacy social/combined definitions merge into
// gaming with their social keys stripped (never unlocking them), and
// other always-locked or unknown categories reject the payload.
func TestSyncedPlanDefinitions(t *testing.T) {
	m := NewMatcher()
	m.SetAllowedPlans(AllPlans)
	m.SetProxyEnabled(true)
	if action, _ := m.MatchForClientProfile("riotgames.com", PlanGaming, nil); action != ActionProxy {
		t.Fatalf("default gaming riot = %v, want PROXY", action)
	}
	// Legacy payload: gaming lists Discord, social lists Riot. Discord
	// is stripped, Riot merges in from the legacy social definition.
	err := m.SetPlanDefinitions(map[string][]string{
		PlanGaming: {"enable_discord"},
		"social":   {"enable_riot"},
		"combined": {"enable_spotify", "enable_steam"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if action, _ := m.MatchForClientProfile("riotgames.com", PlanGaming, nil); action != ActionProxy {
		t.Error("legacy-merged gaming does not proxy riot")
	}
	if action, _ := m.MatchForClientProfile("store.steampowered.com", PlanGaming, nil); action != ActionProxy {
		t.Error("legacy-merged gaming does not proxy steam")
	}
	for _, domain := range []string{"discord.com", "spotify.com"} {
		if action, _ := m.MatchForClientProfile(domain, PlanGaming, nil); action == ActionProxy {
			t.Errorf("synced definitions unlocked %s", domain)
		}
		if action, _ := m.MatchForClientProfile(domain, "combined", nil); action == ActionProxy {
			t.Errorf("legacy profile proxied %s via synced definitions", domain)
		}
	}
	defs := m.PlanDefinitions()
	if len(defs) != 1 {
		t.Fatalf("PlanDefinitions = %v, want only gaming", defs)
	}
	for _, k := range defs[PlanGaming] {
		if IsSocialPolicy(k) {
			t.Errorf("synced gaming definition contains social key %s", k)
		}
	}
	// Per-client policy filtering follows the synced definition.
	got := m.FilterClientPoliciesForPlan(PlanGaming,
		[]string{"enable_riot", "enable_discord", "enable_epic"})
	if len(got) != 1 || got[0] != "enable_riot" {
		t.Errorf("FilterClientPoliciesForPlan = %v, want [enable_riot]", got)
	}
	// Non-social always-locked and unknown categories reject the whole
	// payload and leave the previous definitions in force.
	for _, bad := range []map[string][]string{
		{PlanGaming: {"enable_ai"}},
		{PlanGaming: {"enable_downloads"}},
		{PlanGaming: {"enable_nope"}},
		{"pro": {"enable_riot"}},
	} {
		if err := m.SetPlanDefinitions(bad); err == nil {
			t.Errorf("bad definitions %v accepted", bad)
		}
	}
	if action, _ := m.MatchForClientProfile("riotgames.com", PlanGaming, nil); action != ActionProxy {
		t.Error("rejected definition payload disturbed previous definitions")
	}
	// A gaming subset without a category stops it proxying.
	if err := m.SetPlanDefinitions(map[string][]string{PlanGaming: {"enable_steam"}}); err != nil {
		t.Fatal(err)
	}
	if action, _ := m.MatchForClientProfile("riotgames.com", PlanGaming, nil); action == ActionProxy {
		t.Error("synced gaming subset still proxies removed riot")
	}
	// Nil restores defaults.
	if err := m.SetPlanDefinitions(nil); err != nil {
		t.Fatal(err)
	}
	if action, _ := m.MatchForClientProfile("riotgames.com", PlanGaming, nil); action != ActionProxy {
		t.Error("defaults not restored after nil definitions")
	}
	if got := len(m.PlanDefinitions()[PlanGaming]); got != 17 {
		t.Errorf("default gaming definition = %d keys, want 17", got)
	}
}
