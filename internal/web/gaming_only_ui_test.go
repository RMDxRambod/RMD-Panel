package web

import (
	"strings"
	"testing"
)

// Gaming-only panel: non-gaming services must not appear in the UI at
// all — no locked cards, badges or sections, only the gaming presets.
func TestDashboardShowsOnlyGamingPolicies(t *testing.T) {
	html := readAsset(t, "index.html")
	js := readAsset(t, "js/app.js")
	for _, gone := range []string{
		"data-plan-locked", "policy-locked", "Locked — gaming only",
		"preset-discord", "preset-spotify", "preset-twitch", "preset-kick",
		"preset-google", "preset-ai", "preset-social", "preset-dev403",
		"preset-adblock", "preset-familysafe", "preset-downloads",
		"preset-platforms-extra", "profile-streamer-btn",
		"profile-dev-btn", "profile-privacy-btn",
		"Streaming &amp; Media", "Streaming & Media",
		"Developer &amp; Security", "Developer & Security",
	} {
		if strings.Contains(html, gone) {
			t.Errorf("index.html still shows non-gaming trace %q", gone)
		}
		if strings.Contains(js, gone) {
			t.Errorf("app.js still references non-gaming trace %q", gone)
		}
	}
	gaming := []string{
		"preset-riot", "preset-epic", "preset-steam", "preset-pubg",
		"preset-cod", "preset-supercell", "preset-ea", "preset-blizzard",
		"preset-ubisoft", "preset-rockstar", "preset-xbox",
		"preset-playstation", "preset-roblox", "preset-shooters-extra",
		"preset-anime-gacha", "preset-sports-racing", "preset-coop-survival",
	}
	for _, id := range gaming {
		if !strings.Contains(html, `id="`+id+`"`) {
			t.Errorf("gaming preset %q missing from index.html", id)
		}
	}
}
