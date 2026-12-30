package matcher

import "testing"

// Round 61: enable_downloads (default ON at every client
// creation path) must not lift the PlayStation bulk/update
// veto -- that is what put the console speed test back on
// the relay at 23 kbps. Profile/upload stays proxied.
func TestRound61PlayStationBulkNotLiftable(t *testing.T) {
	m := NewMatcher()
	policies := []string{"enable_playstation", "enable_downloads"}
	for _, d := range []string{
		"gs2.ww.prod.dl.playstation.net",
		"dl.playstation.net",
		"dus01.ps5.update.playstation.net",
		"update.playstation.net",
	} {
		if rule := mustMatchClient(t, m, d, policies, ActionDirect); rule != RuleDownloads {
			t.Errorf("%s rule = %q, want %q", d, rule, RuleDownloads)
		}
	}
	mustMatchClient(t, m, "psn-rsc.prod.dl.playstation.net", policies, ActionProxy)
	mustMatchClient(t, m, "a.upload.dl.playstation.net", policies, ActionProxy)
}
