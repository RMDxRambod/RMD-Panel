package matcher

import "strings"

// The bulk-download plane: the content and patch CDNs a game store pulls its
// multi-gigabyte payloads from.
//
// This answers a question an operator asked before anyone else did — when a
// subscriber installs a 100 GB game, does that install come down the VPS uplink or
// their own line? Today it comes down the VPS, because the CDN hostnames live
// inside the same zones the game presets proxy: *.steampowered.com covers the
// store page and the depot server alike. Every byte the relay carries is a byte
// the operator pays for at VPS bandwidth prices, at whatever speed the route to a
// datacentre on another continent happens to offer.
//
// So this is a veto, not a claim. The names below are indexed into their own rule
// set, consulted between the forced-direct plane and the proxy index, and the only
// thing the switch can do is take a name *out* of the proxy path:
//
//	enabled  → nothing happens; the game preset proxies its CDN exactly as before.
//	disabled → the CDN resolves to its real address and the download goes direct.
//
// Two consequences follow from that shape, and both are why it was chosen over
// indexing these names as a proxy rule of their own:
//
//   - The switch cannot proxy anything the operator did not already ask for. With
//     "Steam & Valve" off, a Steam depot is direct whatever this is set to — there
//     is nothing to subtract from.
//   - Nothing here can be the only rule covering a name. Every domain below is
//     already inside an enabled-by-default proxy preset, which
//     TestEveryDownloadDomainIsProxiedWhenEnabled asserts. A CDN this daemon does
//     not proxy today has nothing to veto and belongs in a game preset first.
//
// Default: OFF — downloads go direct. That is the cheaper default for the operator
// and the faster one for most subscribers, and unlike the alternative it is not the
// one that quietly bills them for a game library.
//
// # The failure this can cause
//
// A subscriber whose own line cannot reach the CDN at all — a block rather than a
// throttle — does not get a slower download with this off. They get a failed one,
// and a launcher that retries forever without saying why. That is the case where
// enabling it is correct, and it is why the switch is per-client as well as global:
// the plan that needs it can have it without every plan paying for it. A client
// policy cannot turn it on when the server has it off; the operator paying for the
// bandwidth keeps the final say.
const RuleDownloads = "Game & App Downloads"

// PresetDownloads is the vetoable set: bulk payload, and only names whose sole job
// is bulk payload.
//
// A veto that strands anything else re-censors what the proxy was installed to open
// up, and the symptom — a launcher that resolves, connects and then does nothing —
// is indistinguishable from the proxy being broken. So a name earns a place here
// only if a subscriber on a censored line loses nothing but download speed by
// having it direct. Reviewed and deliberately left proxied:
//
//   - steamstatic.com, eaassets-a.akamaihd.net, blzstatic.com — storefront images
//     and library art. Small files, and precisely what the game preset was switched
//     on for.
//   - setup.rbxcdn.com — vetoed until round 48 and removed on live
//     evidence: the direct leg to Roblox's client bootstrap is
//     throttled or unreachable on subscriber lines.
//   - dl.playstation.net was likewise removed in round 48, then
//     re-added in round 55 on a same-line A/B: PS5 speed test
//     23.3 kbps through the relay vs 4.6 Mbps direct minutes
//     apart (NAT Type 3 both ways). Bulk packages/speed-test
//     ride the direct leg by default again; profile/avatar and
//     upload names inside the tree stay proxied via
//     downloadVetoExempt. enable_downloads does NOT lift this
//     tree (round 61: every client-creation path defaults that
//     switch on, which silently re-relayed the speed test); a
//     client whose direct leg is genuinely blocked needs the
//     separate, explicit PolicyPSBulkDownloads opt-in below,
//     which no creation path defaults on.
//   - rbxcdn.com beyond setup. — per-play asset streaming, which is latency work,
//     not an install.
//   - riotcdn.net beyond dyn. — the client's own images and the web store.
//   - updates.discord.com, dl.discordapp.net — discord.com is blocked in Iran and a
//     client that cannot reach its updater refuses to launch, so a veto there breaks
//     the application rather than slowing a download.
//   - ttvnw.net, jtvnw.net, twitchcdn.net, scdn.co, sndcdn.com — for a streaming
//     service the CDN is the product. There is no install to separate out.
//   - steamcdn-a.akamaihd.net, blzddist1-a.akamaihd.net, ubistatic-a.akamaihd.net,
//     *.dl.delivery.mp.microsoft.com — no preset proxies these today, so there is
//     nothing to subtract. If one is added to a game preset, add it here in the same
//     commit.
var PresetDownloads = []string{
	// Steam — SteamPipe depot content and Workshop payloads. Both zones are
	// covered by PresetSteam's wildcards, and neither serves anything the store
	// needs in order to open.
	"steamcontent.com",
	"*.steamcontent.com",
	"steamusercontent-a.akamaihd.net",
	"*.steamusercontent-a.akamaihd.net",

	// Epic Games Launcher — chunked installs and patches. The numbered hosts are
	// separate names rather than a wildcard because download*.epicgames.com sits
	// beside ol., account. and tracking., which carry login and entitlement.
	"=download.epicgames.com",
	"=download2.epicgames.com",
	"=download3.epicgames.com",
	"=download4.epicgames.com",
	"=download5.epicgames.com",
	"=download6.epicgames.com",
	"=download7.epicgames.com",
	"=download8.epicgames.com",
	"=download9.epicgames.com",
	"=fastly-download.epicgames.com",
	"epicgames-download.akamaized.net",
	"*.epicgames-download.akamaized.net",
	"epicgames-download1.akamaized.net",
	"*.epicgames-download1.akamaized.net",

	// Xbox app and Microsoft Store game payloads. All under xboxlive.com, which
	// PresetXbox wildcards; the sign-in, presence and title services live on other
	// hosts in that zone and stay proxied.
	"=dlassets.xboxlive.com",
	"=dlassets-ssl.xboxlive.com",
	"=assets1.xboxlive.com",
	"=assets2.xboxlive.com",
	"=d1.xboxlive.com",
	"=d2.xboxlive.com",
	"=xvcf1.xboxlive.com",
	"=xvcf2.xboxlive.com",
	"=xvcf3.xboxlive.com",

	// Battle.net — the CASC content servers. Covered by PresetBlizzard's
	// *.blizzard.com; battle.net itself, which carries login and the launcher's own
	// API, is untouched.
	"cdn.blizzard.com",
	"*.cdn.blizzard.com",
	"=level3.blizzard.com",
	"=edge.blizzard.com",
	"=dist.blizzard.com",
	"=llnw.blizzard.com",

	// Riot's patcher. Only the dynamic-content tree — dyn.riotcdn.net is where the
	// League and Valorant patchers pull their bundles from, while the rest of
	// riotcdn.net serves client art and the web store.
	"dyn.riotcdn.net",
	"*.dyn.riotcdn.net",

	// EA app / Origin install content. PresetEA lists this host explicitly, so the
	// veto has something to subtract from with the preset on.
	"origin-a.akamaihd.net",
	"*.origin-a.akamaihd.net",

	// Ubisoft Connect. static-asset-delivery.cloud.ubi.com stays proxied — that is
	// the launcher's own UI content, not the game.
	"cdn.ubi.com",
	"*.cdn.ubi.com",

	// PlayStation bulk packages + console speed test (round 55),
	// and firmware/game updates (round 61: dus01.ps5.update.*
	// was outside the veto and always relayed).
	"dl.playstation.net",
	"*.dl.playstation.net",
	"update.playstation.net",
	"*.update.playstation.net",

	// Rockstar Games Launcher patches. Social Club, the entitlement service and
	// prod.ros.rockstargames.com all stay proxied.
	"patches.rockstargames.com",
	"*.patches.rockstargames.com",

	// GOG Galaxy installers, under the gog.com wildcard PresetPlatformsExtra owns.
	"cdn.gog.com",
	"*.cdn.gog.com",
}

// downloadVetoExempt is the account plane that lives inside a vetoed bulk
// tree: small, region-checked, HTTPS names that must stay proxied while
// the packages around them go direct.
//
// PlayStation was the case: dl.playstation.net was vetoed as a whole
// tree, but Sony also serves profile/avatar resources (psn-rsc.prod.*)
// and accepts profile/save/screenshot uploads (*.upload.*) from inside
// that tree, and those answered direct — a subscriber could sign in
// through the relay, then fail to set a profile picture because the
// upload/fetch leg went direct (live PS4 report, round 47). Round 48
// removed the dl. tree from the veto entirely, so these names are
// proxied by PresetPlayStation's wildcard like the packages around
// them. The exemption list is kept as a guard: if a bulk tree is ever
// vetoed again, the account plane inside it stays proxied. It lifts
// the veto only where a game preset already proxies the name, so
// switching PlayStation off still sends these direct.
var downloadVetoExempt = []string{
	"=psn-rsc.prod.dl.playstation.net",
	"upload.dl.playstation.net",
	"*.upload.dl.playstation.net",
}

// PolicyPSBulkDownloads is the explicit per-client opt-in that
// lifts the veto for the PlayStation bulk/update trees only
// (round 84). It is deliberately NOT enable_downloads: that
// switch is defaulted ON by every client-creation path, so
// honouring it for dl/update.playstation.net put the console
// speed test back on the relay at 23 kbps (round 61). Nothing
// defaults this key on, it is not a catalogue category and has
// no global toggle; an operator adds it to one client's
// custom_policies only when that client's direct leg to Sony's
// CDN is blocked outright and relaying multi-gigabyte packages
// (at relay speed, on the operator's bandwidth) is the lesser
// evil. Default remains direct so download speed cannot
// collapse. Like enable_downloads it only lifts the veto where
// the PlayStation preset already proxies the name.
const PolicyPSBulkDownloads = "enable_ps_bulk_downloads"

// hasPSBulkDownloadOptIn reports whether a client's policy
// selection carries the explicit PlayStation bulk opt-in.
func hasPSBulkDownloadOptIn(policies []string) bool {
	for _, p := range policies {
		if strings.TrimSpace(p) == PolicyPSBulkDownloads {
			return true
		}
	}
	return false
}

// isPlayStationBulkName reports the PlayStation package/update
// trees whose veto enable_downloads must not lift (round 61);
// only PolicyPSBulkDownloads lifts it (round 84).
// The profile/upload exemption is checked before this in the
// matcher, so account-plane names inside dl.* stay proxied.
func isPlayStationBulkName(d string) bool {
	for _, tree := range []string{
		"dl.playstation.net", "update.playstation.net",
	} {
		if d == tree || len(d) > len(tree)+1 &&
			d[len(d)-len(tree)-1:] == "."+tree {
			return true
		}
	}
	return false
}
