package service

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Stored legacy social/combined subscribers migrate to gaming with
// social custom policies stripped; unknown profiles are not upgraded.
func TestEnsureProfilePlansMigratesLegacy(t *testing.T) {
	db := testDB(t)
	for _, c := range []database.Client{
		{ID: "s1", Name: "Social", Token: "tok-s1", Enabled: true, ProfilePlan: "social",
			CustomPolicies: []string{"enable_steam", "enable_discord", "enable_spotify"}},
		{ID: "c1", Name: "Combined", Token: "tok-c1", Enabled: true, ProfilePlan: "combined",
			CustomPolicies: []string{"enable_twitch"}},
		{ID: "u1", Name: "Unknown", Token: "tok-u1", Enabled: true, ProfilePlan: "pro"},
	} {
		if err := db.SaveClient(c); err != nil {
			t.Fatal(err)
		}
	}
	svc := NewClientService(db, true)
	if fixed := svc.EnsureProfilePlans([]string{"social", "combined"}); fixed < 2 {
		t.Fatalf("EnsureProfilePlans fixed %d, want at least 2", fixed)
	}
	clients, err := db.ListClients()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]database.Client{}
	for _, c := range clients {
		byID[c.ID] = c
	}
	for _, id := range []string{"s1", "c1"} {
		if byID[id].ProfilePlan != "gaming" {
			t.Errorf("%s profile = %q, want gaming", id, byID[id].ProfilePlan)
		}
		for _, pol := range byID[id].CustomPolicies {
			if pol != "enable_steam" {
				t.Errorf("%s kept non-gaming policy %q", id, pol)
			}
		}
	}
	if byID["u1"].ProfilePlan != "pro" {
		t.Errorf("unknown profile upgraded to %q, want left alone", byID["u1"].ProfilePlan)
	}
	// Views never present a legacy profile as social/combined.
	views, err := svc.ListClientViews()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range views {
		if v.ProfilePlan == "social" || v.ProfilePlan == "combined" {
			t.Errorf("client view %s profile = %q", v.ID, v.ProfilePlan)
		}
	}
}

// Fresh creation is gaming-only: social/combined are rejected, empty
// and gaming create gaming subscribers without social policies.
func TestProvisionClientGamingOnly(t *testing.T) {
	svc := NewClientService(testDB(t), true)
	for _, profile := range []string{"social", "combined", "pro"} {
		if _, err := svc.ProvisionClient(CreateClientRequest{Name: "X", Days: 30, ProfilePlan: profile}); err == nil {
			t.Errorf("fresh client with profile %q accepted", profile)
		}
	}
	created, err := svc.ProvisionClient(CreateClientRequest{
		Name: "Gamer", Days: 30,
		CustomPolicies: []string{"enable_steam", "enable_discord"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if created.ProfilePlan != "gaming" {
		t.Errorf("created profile = %q, want gaming", created.ProfilePlan)
	}
	for _, pol := range created.CustomPolicies {
		if pol == "enable_discord" {
			t.Errorf("created client kept social policy: %v", created.CustomPolicies)
		}
	}
}

// Stored sales catalogue and trial migrate to gaming on load.
func TestLoadSalesPlansMigratesLegacy(t *testing.T) {
	db := testDB(t)
	if err := db.SetSetting(SalesBotSettingKey, map[string]any{
		"trial_profile": "combined",
		"plans": []map[string]any{
			{"id": "p1", "name": "Social 30", "profile_plan": "social", "days": 30, "price": 1, "enabled": true},
			{"id": "p2", "name": "Combined 30", "profile_plan": "combined", "days": 30, "price": 2, "enabled": true},
		},
	}); err != nil {
		t.Fatal(err)
	}
	catalog := LoadSalesPlans(db)
	if len(catalog.Plans) != 2 {
		t.Fatalf("plans = %+v", catalog.Plans)
	}
	for _, p := range catalog.Plans {
		if p.ProfilePlan != "gaming" {
			t.Errorf("plan %s profile = %q, want gaming", p.ID, p.ProfilePlan)
		}
	}
	if cfg := LoadSalesBotConfig(db); cfg.TrialProfile != "gaming" {
		t.Errorf("trial profile = %q, want gaming", cfg.TrialProfile)
	}
}
