package matcher

import "testing"

// Panel-synced plan definitions replace the built-in defaults per plan:
// removing a category stops it proxying, adding one enables it, and
// always-locked categories can never be synced in.
func TestSyncedPlanDefinitions(t *testing.T) {
	m := NewMatcher()
	m.SetAllowedPlans([]string{PlanGaming, PlanSocial})
	m.SetProxyEnabled(true)
	if action, _ := m.MatchForClientProfile("riotgames.com", PlanGaming, nil); action != ActionProxy {
		t.Fatalf("default gaming riot = %v, want PROXY", action)
	}
	// Gaming becomes Discord-only; social becomes Riot-only.
	err := m.SetPlanDefinitions(map[string][]string{
		PlanGaming: {"enable_discord"},
		PlanSocial: {"enable_riot"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if action, _ := m.MatchForClientProfile("riotgames.com", PlanGaming, nil); action == ActionProxy {
		t.Error("synced gaming still proxies riot after removal")
	}
	if action, _ := m.MatchForClientProfile("discord.com", PlanGaming, nil); action != ActionProxy {
		t.Error("synced gaming does not proxy added discord")
	}
	if action, _ := m.MatchForClientProfile("riotgames.com", PlanSocial, nil); action != ActionProxy {
		t.Error("synced social does not proxy added riot")
	}
	if action, _ := m.MatchForClientProfile("discord.com", PlanSocial, nil); action == ActionProxy {
		t.Error("synced social still proxies removed discord")
	}
	// Per-client policy filtering follows the synced definition.
	got := m.FilterClientPoliciesForPlan(PlanGaming,
		[]string{"enable_riot", "enable_discord"})
	if len(got) != 1 || got[0] != "enable_discord" {
		t.Errorf("FilterClientPoliciesForPlan = %v, want [enable_discord]", got)
	}
	// Always-locked and unknown categories reject the whole payload
	// and leave the previous definitions in force.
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
	if action, _ := m.MatchForClientProfile("discord.com", PlanGaming, nil); action != ActionProxy {
		t.Error("rejected definition payload disturbed previous definitions")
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
