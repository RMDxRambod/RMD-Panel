package matcher

import (
	"strings"
	"testing"
)

// Round 80: exact-only rules. A plain entry used to index into
// both the exact and the wildcard map, so a preset that named a
// specific third-party host -- "=login.live.com" written plain
// to avoid claiming *.live.com -- still claimed every subdomain
// of that host. Named hosts are now written "=host" and match
// themselves only; plain survives only beside its "*.zone" pair,
// where the zone claim is the intent.
func TestRound80ExactOnlyNamedHosts(t *testing.T) {
	m := NewMatcher()

	// The host itself proxies; a subdomain of it is somebody
	// else's name and resolves direct.
	for _, host := range []string{
		"login.live.com",
		"login.microsoftonline.com",
		"login.microsoft.com",
		"cdn.arkoselabs.com",
		"roblox-api.arkoselabs.com",
		"app.launchdarkly.com",
		"clientstream.launchdarkly.com",
		"events.launchdarkly.com",
		"riotgames.zendesk.com",
	} {
		mustMatch(t, m, host, ActionProxy)
		mustMatch(t, m, "x."+host, ActionDirect)
	}

	// The Discord attachment bucket sits in a locked preset, so
	// Match is direct either way; assert at the index, where
	// the exact-only claim lives.
	const bucket = "discord-attachments-uploads-prd.storage.googleapis.com"
	if _, ok := m.proxied.lookup(bucket, acceptAll); !ok {
		t.Errorf("proxied index does not claim %q", bucket)
	}
	if _, ok := m.proxied.lookup("x."+bucket, acceptAll); ok {
		t.Errorf("proxied index claims x.%s, want exact-only", bucket)
	}

	// A real zone still claims its subdomains, including the
	// named hosts listed exact-only inside it.
	mustMatch(t, m, "anything.riotgames.com", ActionProxy)
	mustMatch(t, m, "auth.riotgames.com", ActionProxy)
	mustMatch(t, m, "x.auth.riotgames.com", ActionProxy)
	mustMatch(t, m, "user.auth.xboxlive.com", ActionProxy)
}

// The forced-direct plane keeps working with exact entries: the
// named host is direct with its forced label, and only the host.
func TestRound80ForcedDirectExactHosts(t *testing.T) {
	m := NewMatcher()

	for _, host := range []string{
		"ena.net.playstation.net",
		"get.net.playstation.net",
		"post.net.playstation.net",
	} {
		if rule := mustMatch(t, m, host, ActionDirect); rule != RuleRealtimeDirect {
			t.Errorf("Match(%q) rule = %q, want %q", host, rule, RuleRealtimeDirect)
		}
	}
	for _, host := range []string{
		"cm.steampowered.com",
		"game.brawlstarsgame.com",
		"game.clashofclans.com",
		"gamea.clashofclans.com",
		"game.clashroyaleapp.com",
		"game.clashroyale.com",
		"game.squadbustersgame.com",
		"game.haydaygame.com",
		"game.boombeach.com",
	} {
		if rule := mustMatch(t, m, host, ActionDirect); rule != RuleUnproxyableDirect {
			t.Errorf("Match(%q) rule = %q, want %q", host, rule, RuleUnproxyableDirect)
		}
	}

	// Subdomains of an exact forced-direct host fall back to the
	// preset zone that claims them.
	mustMatch(t, m, "x.cm.steampowered.com", ActionProxy)
	mustMatch(t, m, "x.ena.net.playstation.net", ActionProxy)

	// Photon keeps its zone pair: host and subdomains alike are
	// forced direct.
	for _, host := range []string{"photonengine.io", "ns.photonengine.io", "exitgames.com", "x.exitgames.com"} {
		if rule := mustMatch(t, m, host, ActionDirect); rule != RuleRealtimeDirect {
			t.Errorf("Match(%q) rule = %q, want %q", host, rule, RuleRealtimeDirect)
		}
	}
}

// The downloads veto and its exemption follow the same forms: a
// numbered download host is vetoed exactly, and the exact
// profile host inside the vetoed dl tree stays proxied while a
// subdomain of it does not inherit the exemption.
func TestRound80DownloadsExactHosts(t *testing.T) {
	m := NewMatcher()

	if rule := mustMatch(t, m, "download.epicgames.com", ActionDirect); rule != RuleDownloads {
		t.Errorf("download.epicgames.com rule = %q, want veto %q", rule, RuleDownloads)
	}
	mustMatch(t, m, "x.download.epicgames.com", ActionProxy)

	mustMatch(t, m, "psn-rsc.prod.dl.playstation.net", ActionProxy)
	if rule := mustMatch(t, m, "x.psn-rsc.prod.dl.playstation.net", ActionDirect); rule != RuleDownloads {
		t.Errorf("x.psn-rsc.prod.dl.playstation.net rule = %q, want veto %q", rule, RuleDownloads)
	}
	// upload keeps its zone pair, so its subdomains stay exempt.
	mustMatch(t, m, "upload.dl.playstation.net", ActionProxy)
	mustMatch(t, m, "x.upload.dl.playstation.net", ActionProxy)
}

// The curation invariant, asserted: in every built-in list a
// plain entry appears only beside its "*.zone" pair. A plain
// entry on its own is a named host that forgot its "=".
func TestRound80NoUnpairedPlainEntries(t *testing.T) {
	lists := map[string][]string{
		"PresetDownloads":    PresetDownloads,
		"downloadVetoExempt": downloadVetoExempt,
	}
	for name, domains := range GetAllPresets() {
		lists[name] = domains
	}
	for _, g := range forcedDirectGroups {
		lists[g.rule] = append(lists[g.rule], g.domains...)
	}
	for name, domains := range lists {
		set := make(map[string]bool, len(domains))
		for _, d := range domains {
			set[d] = true
		}
		for _, d := range domains {
			if strings.HasPrefix(d, "*.") || strings.HasPrefix(d, "=") {
				continue
			}
			if !set["*."+d] {
				t.Errorf("%s lists plain %q without its *. pair; write =%s for a named host", name, d, d)
			}
		}
	}
}

// Index-level forms: "=host" matches only itself, "=*.host" is
// rejected rather than stored as a rule that matches nothing,
// and unindexing the exact form leaves a plain entry's wildcard.
func TestRound80ExactOnlyIndexForms(t *testing.T) {
	rs := newRuleSet()
	rs.index("=login.example.com", "Exact", false)
	rs.index("=*.bad.example.com", "Rejected", false)
	rs.index("=also=bad.example.com", "Rejected", false)
	if n := rs.size(); n != 1 {
		t.Fatalf("index size = %d, want 1 (only the exact host)", n)
	}
	if _, ok := rs.lookup("login.example.com", policyFilter{}); !ok {
		t.Error("exact host does not match itself")
	}
	if _, ok := rs.lookup("x.login.example.com", policyFilter{}); ok {
		t.Error("subdomain of an exact-only host matches")
	}

	rs.index("zone.example.com", "Zone", false)
	rs.unindex("=zone.example.com")
	if _, ok := rs.lookup("zone.example.com", policyFilter{}); ok {
		t.Error("unindex(=zone) left the exact entry")
	}
	if _, ok := rs.lookup("x.zone.example.com", policyFilter{}); !ok {
		t.Error("unindex(=zone) removed the wildcard entry too")
	}
}
