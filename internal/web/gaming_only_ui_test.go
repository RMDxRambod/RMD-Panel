package web

import (
	"os"
	"strings"
	"testing"
)

// Gaming-only panel: non-gaming services must not appear in the React
// UI at all — no locked cards, badges or sections, only gaming presets.
func TestDashboardShowsOnlyGamingPolicies(t *testing.T) {
	meta, err := os.ReadFile("../../frontend/src/pages/policyMeta.ts")
	if err != nil {
		t.Fatalf("read policyMeta.ts: %v", err)
	}
	src := string(meta)
	for _, gone := range []string{
		"discord", "spotify", "twitch", "kick", "google", "social",
		"dev403", "adblock", "familysafe", "downloads", "platforms-extra",
		"data-plan-locked", "policy-locked",
	} {
		if strings.Contains(src, "'"+gone+"'") {
			t.Errorf("policyMeta still lists non-gaming preset %q", gone)
		}
	}
	for _, id := range []string{
		"riot", "epic", "steam", "pubg", "supercell", "ea", "blizzard",
		"ubisoft", "rockstar", "xbox", "playstation", "roblox",
	} {
		if !strings.Contains(src, "'"+id+"'") {
			t.Errorf("gaming preset %q missing from policyMeta", id)
		}
	}
}
