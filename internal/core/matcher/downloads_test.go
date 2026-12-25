package matcher

import (
	"strings"
	"testing"
)

// The download veto is the only rule set whose *disabled* state changes an answer,
// so every test below is written against the state that ships: off. The failure it
// guards against is not a wrong verdict on one name — it is the switch quietly
// doing nothing, or doing more than it was asked, on a subscriber's game library.

// The default. An operator who installs this daemon and switches on Steam gets the
// store proxied and the depot direct, without touching anything.
func TestDownloadVetoIsOffByDefault(t *testing.T) {
	m := NewMatcher()

	if DefaultRuleEnabled("enable_downloads") {
		t.Error("DefaultRuleEnabled(enable_downloads) = true; the dashboard would offer the " +
			"switch ON while NewMatcher holds it OFF, and the first unrelated save would " +
			"post that back and start relaying installs")
	}
	if m.IsRuleEnabled(RuleDownloads) {
		t.Error("NewMatcher enabled the download veto")
	}
	// And it is not a blocking rule, so nothing derived from IsBlockingRule treats it
	// as a sinkhole.
	if IsBlockingRule(RuleDownloads) {
		t.Error("IsBlockingRule(RuleDownloads) = true; it proxies nothing and sinkholes nothing")
	}

	rule := mustMatch(t, m, "steamcontent.com", ActionDirect)
	if rule != RuleDownloads {
		t.Errorf("rule = %q, want %q — the query log has to name the reason a depot went "+
			"direct, or an operator debugging a slow install has nothing to look at", rule, RuleDownloads)
	}
}

// The downloads category is locked OFF in the games-only build, which is the
// position where the veto is active: no config, API call or dashboard toggle
// can start relaying game installs. The per-domain escape hatch is Custom
// Proxy (TestCustomProxyOverridesTheDownloadVeto), not the category switch.
func TestDownloadVetoCannotBeSwitchedOff(t *testing.T) {
	m := NewMatcher()
	if m.SetRuleEnabled("enable_downloads", true) {
		t.Error("SetRuleEnabled(enable_downloads, true) applied; the category is locked")
	}
	if m.IsRuleEnabled("enable_downloads") {
		t.Error("enable_downloads reports enabled after a refused enable")
	}
	rule := mustMatch(t, m, "steamcontent.com", ActionDirect)
	if rule != RuleDownloads {
		t.Errorf("rule = %q, want %q", rule, RuleDownloads)
	}
	// The store beside the depot is still proxied: the veto subtracts, it does
	// not take the game category down with it.
	mustMatch(t, m, "store.steampowered.com", ActionProxy)
}

// Every domain in the set resolves direct under the permanently-active veto.
// A name that came back PROXY here would be a depot the lock failed to keep
// off the relay; a name attributed to anything but the veto (or a
// forced-direct rule) would mean the set is indexed as an action of its own.
func TestEveryDownloadDomainIsDirectUnderTheVeto(t *testing.T) {
	m := NewMatcher()

	for _, d := range PresetDownloads {
		probe := strings.TrimPrefix(normalizeDomain(d), "*.")
		t.Run(probe, func(t *testing.T) {
			action, rule := m.Match(probe)
			if action != ActionDirect {
				t.Fatalf("Match(%q) = %v (%s), want DIRECT under the locked download veto", probe, action, rule)
			}
		})
	}
}

// A wildcard entry has to cover the hosts a launcher actually resolves, not just the
// zone apex. These are the names that appear in a real install.
func TestDownloadVetoCoversSubdomains(t *testing.T) {
	m := NewMatcher()

	for _, d := range []string{
		"valve.cs.download.steamcontent.com",
		"gs2.ww.prod.dl.playstation.net",
		"blzddist1.cdn.blizzard.com",
		"cdn.gog.com",
		"patches.rockstargames.com",
	} {
		t.Run(d, func(t *testing.T) {
			if rule := mustMatch(t, m, d, ActionDirect); rule != RuleDownloads {
				t.Errorf("rule = %q, want %q", rule, RuleDownloads)
			}
		})
	}
}

// The curation rule, asserted rather than left in a comment: the veto must not touch
// anything a subscriber needs in order to reach a store, sign in, or launch a client.
// Each of these is inside a zone the veto also draws from, so an over-broad entry —
// steamstatic.com instead of steamcontent.com, rbxcdn.com instead of setup. — lands
// here first.
func TestDownloadVetoLeavesTheStorefrontAlone(t *testing.T) {
	m := NewMatcher()

	for _, d := range []string{
		"cdn.cloudflare.steamstatic.com",      // store art and library images
		"store.steampowered.com",              // the store itself
		"account.epicgames.com",               // Epic sign-in
		"ol.epicgames.com",                    // Epic entitlements
		"eaassets-a.akamaihd.net",             // EA storefront art
		"prod.ros.rockstargames.com",          // Rockstar entitlement service
		"static-asset-delivery.cloud.ubi.com", // Ubisoft Connect's own UI content
		"assetgame.roblox.com",                // per-play asset streaming
		"blzstatic.com",                       // Battle.net launcher art
	} {
		t.Run(d, func(t *testing.T) { mustMatch(t, m, d, ActionProxy) })
	}
}

// Per-client scope. The four states the operator asked for, in one place, because the
// interaction between a global switch and a plan is where a reseller loses money or a
// subscriber loses a download.
func TestDownloadVetoPerClientMatrix(t *testing.T) {
	const depot = "steamcontent.com"

	t.Run("per-client switch open proxies the depot", func(t *testing.T) {
		m := NewMatcher() // global veto locked on
		mustMatchClient(t, m, depot, []string{"enable_steam", "enable_downloads"}, ActionProxy)
	})

	t.Run("per-client switch closed keeps the depot direct", func(t *testing.T) {
		m := NewMatcher()
		mustMatchClient(t, m, depot, []string{"enable_steam"}, ActionDirect)
		mustMatchClient(t, m, "store.steampowered.com", []string{"enable_steam"}, ActionProxy)
	})

	// Round 9: the downloads switch alone is NOT an explicit
	// no-game selection. A fresh client with only the switch on
	// inherits every game category (and gets downloads open);
	// before this it stored ["enable_downloads"] and lost all
	// games. An explicit category list still restricts, and a
	// globally-off category still proxies nothing.
	t.Run("switch alone inherits games, explicit list still restricts", func(t *testing.T) {
		m := NewMatcher()
		mustMatchClient(t, m, depot, []string{"enable_downloads"}, ActionProxy)
		mustMatchClient(t, m, "store.steampowered.com", []string{"enable_downloads"}, ActionProxy)
		mustMatchClient(t, m, "auth.eu.riotgames.com", []string{"enable_downloads"}, ActionProxy)
		// Explicit selection without Steam: depot stays direct
		// even with downloads open.
		mustMatchClient(t, m, depot, []string{"enable_riot", "enable_downloads"}, ActionDirect)
		mustMatchClient(t, m, "auth.eu.riotgames.com", []string{"enable_riot", "enable_downloads"}, ActionProxy)
		// Global category off: inheritance has nothing to inherit.
		m.SetRuleEnabled("enable_steam", false)
		mustMatchClient(t, m, depot, []string{"enable_downloads"}, ActionDirect)
		mustMatchClient(t, m, depot, []string{"enable_steam", "enable_downloads"}, ActionDirect)
	})

	t.Run("global enable attempt still refused, per-client still works", func(t *testing.T) {
		m := NewMatcher()
		if m.SetRuleEnabled("enable_downloads", true) {
			t.Fatal("enable_downloads could be switched on globally; it is locked")
		}
		mustMatchClient(t, m, depot, []string{"enable_steam", "enable_downloads"}, ActionProxy)
		mustMatchClient(t, m, depot, []string{"enable_steam"}, ActionDirect)
		// No client selection: global veto still direct.
		mustMatch(t, m, depot, ActionDirect)
	})

	t.Run("a client with no plan inherits the veto", func(t *testing.T) {
		m := NewMatcher()
		mustMatchClient(t, m, depot, nil, ActionDirect)
	})

	t.Run("filters preserve the per-client switch only", func(t *testing.T) {
		m := NewMatcher()
		got := m.FilterClientPoliciesForPlan("gaming",
			[]string{"enable_steam", "enable_downloads", "enable_discord"})
		if len(got) != 2 || got[0] != "enable_steam" || got[1] != "enable_downloads" {
			t.Errorf("FilterClientPoliciesForPlan = %v, want [enable_steam enable_downloads]", got)
		}
	})
}

// With the game preset off there is nothing to subtract, so the veto's state must not
// matter. This is the property that made a fifth rule set the right shape instead of
// indexing these names as a proxy rule: the alternative proxied a Steam depot for an
// operator who had switched Steam off.
func TestDownloadVetoCannotProxyWhatThePresetDoesNot(t *testing.T) {
	for _, vetoOn := range []bool{false, true} {
		m := NewMatcher()
		m.SetRuleEnabled("enable_steam", false)
		m.SetRuleEnabled("enable_downloads", vetoOn)
		if action, rule := m.Match("steamcontent.com"); action != ActionDirect {
			t.Errorf("with Steam off and the veto=%v, Match = %v (%s), want DIRECT", vetoOn, action, rule)
		}
	}
}

// Custom proxied domains are locked empty in the customer panel: naming a
// download host must not lift the veto (or proxy anything at all).
func TestCustomProxyCannotOverrideTheDownloadVeto(t *testing.T) {
	m := NewMatcher()
	m.SetCustomRules([]string{"steamcontent.com"}, nil, nil, nil)
	if rule := mustMatch(t, m, "steamcontent.com", ActionDirect); rule != RuleDownloads {
		t.Errorf("rule = %q, want %q", rule, RuleDownloads)
	}
	if rule := mustMatch(t, m, "valve.cs.download.steamcontent.com", ActionDirect); rule != RuleDownloads {
		t.Errorf("subdomain rule = %q, want %q", rule, RuleDownloads)
	}
}

// Custom Block still outranks everything: the veto answers DIRECT, and an operator who
// asked for a name to stop resolving must not get a direct answer instead.
func TestCustomBlockOutranksTheDownloadVeto(t *testing.T) {
	m := NewMatcher()
	m.SetCustomRules(nil, []string{"steamcontent.com"}, nil, nil)

	if rule := mustMatch(t, m, "steamcontent.com", ActionBlock); rule != RuleCustomBlock {
		t.Errorf("rule = %q, want %q", rule, RuleCustomBlock)
	}
}

// The veto set is not counted as an action index. If it ever is, the dashboard's
// "proxied domains" figure double-counts every CDN and the number stops meaning
// anything an operator can check.
func TestDownloadVetoDoesNotChangeRuleCounts(t *testing.T) {
	m := NewMatcher()
	directOff, blockedOff, proxiedOff := m.RuleCounts()

	m.SetRuleEnabled("enable_downloads", true)
	directOn, blockedOn, proxiedOn := m.RuleCounts()

	if directOff != directOn || blockedOff != blockedOn || proxiedOff != proxiedOn {
		t.Errorf("RuleCounts changed with the veto: (%d,%d,%d) -> (%d,%d,%d)",
			directOff, blockedOff, proxiedOff, directOn, blockedOn, proxiedOn)
	}
	if proxiedOff == 0 {
		t.Fatal("proxied count is 0, so this test proved nothing")
	}
}

// A forced-direct name must stay direct and keep its own label. The veto is consulted
// after the real-time plane precisely so a name in both is attributed to the reason
// that cannot be switched off.
func TestForcedDirectOutranksTheDownloadVeto(t *testing.T) {
	m := NewMatcher()
	m.SetRuleEnabled("enable_downloads", true)

	if rule := mustMatch(t, m, "cm.steampowered.com", ActionDirect); rule != RuleUnproxyableDirect {
		t.Errorf("rule = %q, want %q", rule, RuleUnproxyableDirect)
	}
}
