package matcher

import (
	"slices"
	"testing"
)

// Round 84: PlayStation bulk/update stays direct under the
// default-on enable_downloads (round 61), and the only lift is
// the explicit, never-defaulted PolicyPSBulkDownloads opt-in.
// Profile/upload inside the tree stays proxied in every state.
func TestRound84PSBulkExplicitOptIn(t *testing.T) {
	m := NewMatcher()
	bulk := []string{
		"gs2.ww.prod.dl.playstation.net",
		"dl.playstation.net",
		"dus01.ps5.update.playstation.net",
		"update.playstation.net",
	}

	// Default client shape: enable_downloads on, no opt-in.
	def := []string{"enable_playstation", "enable_downloads"}
	for _, d := range bulk {
		if rule := mustMatchClient(t, m, d, def, ActionDirect); rule != RuleDownloads {
			t.Errorf("default %s rule = %q, want %q", d, rule, RuleDownloads)
		}
	}

	// Explicit opt-in (with or without enable_downloads) relays
	// exactly the bulk trees.
	for _, policies := range [][]string{
		{"enable_playstation", PolicyPSBulkDownloads},
		{"enable_playstation", "enable_downloads", PolicyPSBulkDownloads},
	} {
		for _, d := range bulk {
			mustMatchClient(t, m, d, policies, ActionProxy)
		}
		// Profile/avatar + upload stay proxied either way.
		mustMatchClient(t, m, "psn-rsc.prod.dl.playstation.net", policies, ActionProxy)
		mustMatchClient(t, m, "a.upload.dl.playstation.net", policies, ActionProxy)
	}
	mustMatchClient(t, m, "psn-rsc.prod.dl.playstation.net", def, ActionProxy)
	mustMatchClient(t, m, "a.upload.dl.playstation.net", def, ActionProxy)

	// The opt-in lifts nothing else: another store's depot is
	// still vetoed without enable_downloads.
	mustMatchClient(t, m, "steamcontent.com",
		[]string{"enable_steam", PolicyPSBulkDownloads}, ActionDirect)

	// Opt-in alone is not an explicit no-game selection
	// (hasPolicy): categories are inherited like enable_downloads.
	mustMatchClient(t, m, bulk[0], []string{PolicyPSBulkDownloads}, ActionProxy)

	// But it cannot proxy what the preset does not: an explicit
	// selection without PlayStation keeps bulk direct.
	mustMatchClient(t, m, bulk[0],
		[]string{"enable_riot", PolicyPSBulkDownloads}, ActionDirect)

	// No global/no-client path lifts it: the veto default holds.
	mustMatch(t, m, bulk[0], ActionDirect)
	mustMatchClient(t, m, bulk[0], nil, ActionDirect)
}

// The opt-in must survive every policy filter on its way from a
// panel snapshot to the matcher, and must not become a catalogue
// category (which a creation path or global toggle could then
// default on).
func TestRound84PSBulkOptInSurvivesFilters(t *testing.T) {
	m := NewMatcher()
	in := []string{"enable_playstation", PolicyPSBulkDownloads}
	for name, got := range map[string][]string{
		"FilterClientPolicies":        FilterClientPolicies(in),
		"FilterClientPoliciesForPlan": FilterClientPoliciesForPlan(PlanGaming, in),
		"m.FilterClientPolicies":      m.FilterClientPolicies(in),
		"m.FilterClientPoliciesForPlan": m.FilterClientPoliciesForPlan(
			PlanGaming, in),
	} {
		if !slices.Contains(got, PolicyPSBulkDownloads) {
			t.Errorf("%s = %v, want %q preserved", name, got, PolicyPSBulkDownloads)
		}
	}
	if _, ok := PresetRuleKeys[PolicyPSBulkDownloads]; ok {
		t.Errorf("%q is in PresetRuleKeys; it must stay a non-category opt-in",
			PolicyPSBulkDownloads)
	}
	for _, e := range PolicyCatalog() {
		if e.Key == PolicyPSBulkDownloads {
			t.Errorf("%q is in PolicyCatalog; no global toggle may offer it",
				PolicyPSBulkDownloads)
		}
	}
}
