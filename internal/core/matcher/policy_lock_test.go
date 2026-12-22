package matcher

import "testing"

// The games-only contract, pinned in one place: exactly seventeen categories
// may be enabled, the thirteen named non-game categories are locked, and the
// catalogue says so.
func TestGamesOnlyPolicyLock(t *testing.T) {
	wantGames := []string{
		"enable_riot", "enable_epic", "enable_steam", "enable_pubg",
		"enable_call_of_duty", "enable_supercell", "enable_ea", "enable_blizzard",
		"enable_ubisoft", "enable_rockstar", "enable_xbox", "enable_playstation",
		"enable_roblox", "enable_shooters_extra", "enable_anime_gacha",
		"enable_sports_racing", "enable_coop_survival",
	}
	wantLocked := []string{
		"enable_platforms_extra", "enable_discord", "enable_spotify",
		"enable_soundcloud", "enable_twitch", "enable_kick", "enable_google",
		"enable_ai", "enable_social", "enable_dev403", "enable_downloads",
		"enable_adblock", "enable_familysafe",
	}
	if got := GamePolicyKeys(); len(got) != len(wantGames) {
		t.Fatalf("GamePolicyKeys() = %v, want %d keys", got, len(wantGames))
	}
	for _, key := range wantGames {
		if !IsGamePolicy(key) || IsLockedPolicy(key) {
			t.Errorf("%s: game=%v locked=%v, want game and unlocked", key, IsGamePolicy(key), IsLockedPolicy(key))
		}
	}
	for _, key := range wantLocked {
		if IsGamePolicy(key) || !IsLockedPolicy(key) {
			t.Errorf("%s: game=%v locked=%v, want locked and not a game", key, IsGamePolicy(key), IsLockedPolicy(key))
		}
		// Display-name form is locked too.
		if !IsLockedPolicy(PresetRuleKeys[key]) {
			t.Errorf("%s (%q) is not locked by display name", key, PresetRuleKeys[key])
		}
	}
	if len(GamePolicyKeys())+len(LockedPolicyKeys()) != len(PresetRuleKeys) {
		t.Error("game + locked keys do not cover every preset")
	}

	m := NewMatcher()
	for _, key := range wantLocked {
		if m.SetRuleEnabled(key, true) {
			t.Errorf("SetRuleEnabled(%q, true) applied; locked categories must refuse", key)
		}
		if m.IsRuleEnabled(key) {
			t.Errorf("IsRuleEnabled(%q) = true on a fresh matcher", key)
		}
		if DefaultRuleEnabled(key) {
			t.Errorf("DefaultRuleEnabled(%q) = true for a locked category", key)
		}
	}
	for _, key := range wantGames {
		if !m.SetRuleEnabled(key, true) || !m.IsRuleEnabled(key) {
			t.Errorf("game category %q could not be enabled", key)
		}
	}

	lockedInCatalog := map[string]bool{}
	for _, e := range PolicyCatalog() {
		lockedInCatalog[e.Key] = e.Locked
	}
	for _, key := range wantLocked {
		if !lockedInCatalog[key] {
			t.Errorf("catalogue entry %q is not marked locked", key)
		}
	}
	for _, key := range wantGames {
		if lockedInCatalog[key] {
			t.Errorf("catalogue entry %q is marked locked but is a game", key)
		}
	}
}

// A per-client plan naming a locked category gets nothing for it, and the
// stored selection is cleaned on write by FilterClientPolicies.
func TestLockedPoliciesNeverMatchForClients(t *testing.T) {
	m := NewMatcher()
	mustMatchClient(t, m, "discord.com", []string{"enable_discord"}, ActionDirect)
	mustMatchClient(t, m, "open.spotify.com", []string{"enable_spotify", "enable_riot"}, ActionDirect)
	mustMatchClient(t, m, "auth.riotgames.com", []string{"enable_spotify", "enable_riot"}, ActionProxy)

	got := FilterClientPolicies([]string{"enable_riot", "enable_discord", "", "enable_google", "enable_steam"})
	want := []string{"enable_riot", "enable_steam"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("FilterClientPolicies = %v, want %v", got, want)
	}
}

// Custom proxied domains/records are locked empty entirely — not even a
// game domain may be added by hand.
func TestCustomProxyCannotBypassTheLock(t *testing.T) {
	m := NewMatcher()
	for _, entry := range []string{
		"discord.com",        // a locked preset's own domain
		"*.discord.com",      // its wildcard form
		"gateway.discord.gg", // under a locked domain
		"spotify.com",
		"*.com", // would proxy everything, locked names included
		"com",
	} {
		m.SetCustomRules([]string{entry}, nil, nil, nil)
		mustMatch(t, m, "discord.com", ActionDirect)
		mustMatch(t, m, "open.spotify.com", ActionDirect)
		mustMatch(t, m, "example.com", ActionDirect)
	}

	// A parent that covers a locked name is refused as a whole; the operator
	// can still name the game subdomain under it specifically if one exists.
	m.SetCustomRules([]string{"google.com"}, nil, nil, nil)
	mustMatch(t, m, "mail.google.com", ActionDirect)

	m.SetCustomRules([]string{"newgame.example.com", "*.regional-game.example.net"}, nil, nil, nil)
	mustMatch(t, m, "newgame.example.com", ActionDirect)
	mustMatch(t, m, "eu.regional-game.example.net", ActionDirect)

	// Custom A records are dropped the same way, game hostnames included.
	m.SetCustomRules(nil, nil, nil, map[string]string{
		"discord.com":       "203.0.113.9",
		"pin.riotgames.com": "203.0.113.10",
	})
	if _, ok := m.GetCustomRecord("discord.com"); ok {
		t.Error("custom record for locked discord.com survived")
	}
	if ip, ok := m.GetCustomRecord("pin.riotgames.com"); ok {
		t.Errorf("custom record for a game hostname = %q, %v; want locked empty", ip, ok)
	}
}

// The license gate: with the proxy plane disabled, game names resolve direct
// (real upstream answers) and custom records for proxy-plane names are
// suppressed; re-enabling restores the operator's configuration untouched.
func TestProxyGateFallsBackToDirect(t *testing.T) {
	m := NewMatcher()
	m.SetCustomRules(nil, nil, nil, map[string]string{
		"auth.riotgames.com": "203.0.113.9",
		"pin.example.com":    "203.0.113.10",
	})
	mustMatch(t, m, "riotgames.com", ActionProxy)
	if !m.ProxyEnabled() {
		t.Fatal("fresh matcher reports the proxy gate closed")
	}

	m.SetProxyEnabled(false)
	if m.ProxyEnabled() {
		t.Fatal("ProxyEnabled() = true after SetProxyEnabled(false)")
	}
	if rule := mustMatch(t, m, "riotgames.com", ActionDirect); rule == "Direct" {
		t.Error("license-gated verdict carries the plain Direct label; the log must say why")
	}
	mustMatchClient(t, m, "auth.riotgames.com", []string{"enable_riot"}, ActionDirect)
	if _, ok := m.GetCustomRecord("auth.riotgames.com"); ok {
		t.Error("custom record for a proxy-plane name answered while the gate is closed")
	}
	if _, ok := m.GetCustomRecord("pin.example.com"); ok {
		t.Error("custom record answered; records are locked empty")
	}
	// Rule toggles are not the gate's business.
	if !m.IsRuleEnabled("enable_riot") {
		t.Error("closing the license gate rewrote the operator's rule toggles")
	}

	m.SetProxyEnabled(true)
	mustMatch(t, m, "riotgames.com", ActionProxy)
	if _, ok := m.GetCustomRecord("auth.riotgames.com"); ok {
		t.Error("custom record answered after gate reopened; records are locked empty")
	}
}
