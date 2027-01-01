package matcher

import "strings"

// The forced-direct plane: names this daemon must not answer with the proxy.
//
// An ActionProxy verdict does not forward anything by itself. The DNS handler
// answers A with the VPS address and sinks AAAA to stop the IPv6 bypass
// (internal/core/dns/handler.go), and the client then opens a connection to that
// address — which only reaches the operator's proxy if the proxy happens to be
// listening on the port the client chose, and only produces a relay if the first
// bytes the client sends name the destination. internal/core/proxy/sni.go binds
// TCP and nothing else, on the relay ports — HTTPSPort, HTTPPort, 5223, 5222,
// 2099, 8393 and (best-effort, round 69) the PlayStation ports 3478-3480/8080 —
// and reads the destination out of a TLS SNI extension or an HTTP Host header.
// Binding a port does not make a binary protocol relayable: without a readable
// destination the connection still has nowhere to go (round 71, below).
//
// Two ways a name can fail that, both with the same symptom:
//
//   - Wrong transport. Proxying a hostname whose real traffic is UDP does not
//     slow that traffic down, it removes it. The client is handed an address
//     where nothing answers.
//   - Wrong port, or no readable destination. A TCP service on a port outside
//     that list reaches a closed port — a refusal on a bare host, a connect
//     timeout behind the default-deny firewall every VPS ships with. A service
//     that does land on 443 but does not speak TLS has no SNI to read, so the
//     relay drops it.
//
// In every case the substitution happened in DNS, so the client cannot discover
// that the name it looked up is not the service: it resolves successfully,
// connects to a real address, and finds nothing that answers it.
//
// forcedDirectGroups lists the names for which that is known to be true, each
// with the label the query log should carry for it. They are indexed into their
// own rule set and consulted ahead of every proxy rule, so the invariant lives in
// one place that a test can assert, rather than as an absence in a thousand-line
// preset file that the next person to add a domain will never know about.
//
// A name listed here behaves exactly as it would with no rule at all, which is
// already what the matcher returns for anything it does not recognise — so adding
// to this list is the safe direction. Taking the wrong name out of it silently
// breaks a game.
//
// Reviewed and deliberately left proxied:
//
//   - *.pvp.net — League of Legends chat and the PVP.net RTM service run on
//     5222, 5223 and 2099, which the proxy does listen on.
//   - *.steamserver.net, *.demonware.net — the addresses a client sends game
//     traffic to arrive from matchmaking as literal IPs rather than through these
//     names, so proxying the names does not touch the game plane. Steam's
//     WebSocket connection managers are the exception that argues for keeping
//     them: those are real TLS on 443 under this zone, they carry SNI, and they
//     are the path a current client logs in over — see cm.steampowered.com below.
//   - router.discordapp.net — reachable over the wildcard for that zone in any
//     case, and it is the discovery call, not the media path.
//   - *.xboxlive.com — Microsoft's own network documentation puts Xbox
//     services on TCP 443; the NAT plane is Teredo (UDP 3544) to a
//     microsoft.com name no preset claims, so it already resolves direct.
//   - PlayStation profile/avatar/auth/store APIs (account.np.ac.*,
//     auth.np.ac.*, *.np.community.*, image.api.playstation.com,
//     ca.account.sony.com) — HTTPS on 443 with SNI. These are the names a
//     sanctioned-region subscriber actually needs relayed; forcing them
//     direct to "fix NAT" would re-block sign-in and profile edits. Only
//     the STUN, connection-test and push/communication names below leave
//     the proxy; the dl.playstation.net package tree stays proxied too
//     (round 48, downloads.go).
type forcedDirectGroup struct {
	rule    string
	domains []string
}

var forcedDirectGroups = []forcedDirectGroup{
	{
		rule: RuleRealtimeDirect,
		domains: []string{
			// Discord voice and video: WebRTC media over UDP in the ephemeral
			// range. Removed from PresetDiscord in favour of this list.
			//
			// The wildcard also covers latency.discord.media, which is how the
			// client measures each voice region before picking one. Proxying that
			// name makes every region measure as the distance to the VPS, so the
			// client keeps selecting a region on the wrong continent even in the
			// cases where voice does eventually connect.
			"discord.media",
			"*.discord.media",

			// Vivox — the voice backend for Valorant, League of Legends, Rainbow
			// Six Siege and other Unity titles. Media is RTP over UDP. Removed
			// from PresetRiot in favour of this list, which also covers the
			// bop.vivox.com and v5.vivox.com hosts that preset named individually.
			"vivox.com",
			"*.vivox.com",

			// PlayStation NAT traversal. The console's connection test and
			// every P2P session start with a STUN binding request over UDP
			// 3478/3479 to a regional host under this subtree
			// (us.np.stun.playstation.net is the documented shape), and
			// Sony's own port list puts NP matching on UDP 3478/3479 too.
			// PresetPlayStation wildcards *.playstation.net, so without
			// this entry the STUN name answered with the node address:
			// sign-in (HTTPS) succeeded, the binding request went to a
			// UDP port nothing listens on, and the console reported
			// "NAT Type: Failed" / "Can't connect to the server within
			// the time limit" while ordinary HTTPS traffic still flowed
			// through the relay — live PS5 evidence, round 47. The
			// wildcard walk matches any depth, so region.np.stun.* and
			// any future regional shape are covered. isNATTraversalName
			// below is the same guard generalised to every preset.
			"stun.playstation.net",
			"*.stun.playstation.net",

			// PlayStation's connection-test names. ena/get/post are
			// the three hosts the console test itself measures (the
			// same three names PS DNS tools exempt from rewriting):
			// they must all sit on the same leg or the test is
			// meaningless. Round 69 proxied post with the PSN
			// communication plane and the live console test then
			// measured download direct at 55.7 Mbps and upload
			// through the relay at 12.6 kbps (round 70). The
			// the test trio does not.
			"=ena.net.playstation.net",
			"=get.net.playstation.net",
			"=post.net.playstation.net",

			// PlayStation push/presence (communication) plane.
			// Round 69 proxied it hoping the relay's new TCP
			// 3478-3480/8080 listeners would carry it; the live
			// 1.2.19 console test then failed to enter games
			// (Roblox/Stumble Guys stuck at login, PSN drop):
			// this plane speaks Sony's binary framing, which
			// the SNI/Host relay cannot read a destination
			// from, so a proxied answer is a black hole, not a
			// relay (round 71). Direct again, as before
			// round 69. The account/profile/store HTTPS plane
			// stays proxied (see the reviewed list above).
			"communication.playstation.net",
			"*.communication.playstation.net",

			// Photon Cloud (Exit Games) — Stumble Guys' multiplayer
			// backend (Photon Quantum) and many Unity titles. The
			// nameserver/master/game legs are UDP 5058/5055/5056
			// (and 27000-27002), which this TCP relay cannot carry.
			// No preset claims these zones today, so they already
			// resolve direct; listing them here pins that verdict
			// so a future Scopely/Unity wildcard cannot blackhole
			// matchmaking the way *.roblox.com blackholed qdmux.
			"photonengine.io",
			"*.photonengine.io",
			"exitgames.com",
			"*.exitgames.com",

			// Roblox's game plane. Roblox documents the experience
			// itself as UDP 49152-65535 and the website/launch
			// plane as HTTP/HTTPS, and the join script hands the
			// client its game endpoint as a name under this
			// subtree — <token>-<machine>-<port>.<edge>.qdmux.
			// roblox.com — which the client then speaks
			// QUIC/WebTransport (UDP) to. PresetRoblox wildcards
			// *.roblox.com, so without this entry the qdmux name
			// answered with the node address: login, APIs and
			// assets (HTTPS with SNI) flowed through the relay
			// and the game session's UDP went to an address where
			// nothing listens — "Roblox didn't go" with a working
			// web plane. The wildcard walk matches any depth, so
			// the two-label join shape is covered. Voice WebRTC
			// STUN/TURN names under the same zone are covered by
			// isNATTraversalName below; the account plane
			// (auth/apis/gamejoin/assetdelivery, the Arkose
			// captcha hosts) stays proxied in PresetRoblox.
			"qdmux.roblox.com",
			"*.qdmux.roblox.com",
		},
	},
	{
		rule: RuleUnproxyableDirect,
		domains: []string{
			// Steam's connection manager: the client's control channel for login,
			// friends, chat and presence. Covered by *.steampowered.com in
			// PresetSteam, and the last name in the presets whose port assumption
			// was recorded as untested rather than settled.
			//
			// Settled here from this daemon's side rather than Valve's, which is
			// the half that can be checked. The connection manager is reached on
			// TCP 27017-27019 with 443 as the fallback. Nothing binds 27017-27019
			// on the VPS, so those attempts reach a closed port and cost the client
			// a connect timeout each behind any default-deny firewall; and the
			// fallback on 443 is Valve's own binary framing, not TLS, so there is
			// no SNI for the relay to read and the connection is dropped. Neither
			// outcome is the degradation the preset was assuming.
			//
			// Forcing it direct costs nothing that the operator wanted. What the
			// Steam preset is for is the store, the community pages and the CDN,
			// all HTTPS with SNI and all still proxied; and a current client does
			// not log in through this name at all — it fetches a connection-manager
			// list from api.steampowered.com over HTTPS and connects to a
			// WebSocket manager under *.steamserver.net on 443, both of which carry
			// SNI and both of which stay proxied. So the censored path to logging
			// in is untouched, and the path that this proxy cannot carry stops
			// being advertised as one it can.
			"=cm.steampowered.com",

			// Google's update CDNs (v2.2.0 Google preset). *.google.com in
			// PresetGoogle unavoidably covers these subdomains, and proxying them
			// buys an operator nothing: they serve large package downloads —
			// Chrome installers, Android SDK parts — whose bytes land on the VPS
			// NIC for traffic nobody buys a subscription to unblock. gvt1/gvt2
			// are the download redirectors of the same plane. They are excluded
			// the same way Discord's voice zone is: forced direct, ahead of every
			// proxy rule, so the exclusion cannot be lost to a wildcard again.
			"dl.google.com",
			"*.dl.google.com",
			"gvt1.com",
			"*.gvt1.com",
			"gvt2.com",
			"*.gvt2.com",

			// Supercell's game servers: a raw TCP socket on port 9339
			// with the game's own framing — no TLS, no SNI, and a port
			// nothing here binds. The title zones are wildcarded by
			// PresetSupercell, so game.* answered with the node address
			// and the game itself could never connect, while the
			// HTTPS service/supercell-id names beside it worked. Only
			// the documented game hosts are listed; the rest of each
			// zone (store, ID, CDN) stays proxied.
			"=game.brawlstarsgame.com",
			"=game.clashofclans.com",
			"=gamea.clashofclans.com",
			"=game.clashroyaleapp.com",
			// Round 47: same game.* raw-TCP shape for the other
			// wildcarded Supercell zones; a name that does not
			// exist costs nothing, a real one was a black hole.
			"=game.clashroyale.com",
			"=game.squadbustersgame.com",
			"=game.haydaygame.com",
			"=game.boombeach.com",

			// EA's Blaze redirector: every EA title's online session
			// starts by dialing <title>.gosredirector.ea.com on TCP
			// 42127 (binary framing, no SNI). *.ea.com in PresetEA and
			// the sports preset claimed it, so FC/Apex/Battlefield
			// matchmaking signalling went to a closed port on the node
			// while accounts.ea.com HTTPS sign-in worked.
			"gosredirector.ea.com",
			"*.gosredirector.ea.com",

			// Battle.net's login/session service: <region>.actual.
			// battle.net on TCP 1119, again not HTTPS and not a bound
			// port. *.battle.net in PresetBlizzard claimed it, so the
			// launcher's web sign-in could succeed and the session
			// connection that follows it timed out against the node.
			"actual.battle.net",
			"*.actual.battle.net",
		},
	},
}

// isNATTraversalName reports whether a hostname names a STUN or TURN
// service by its labels: "stun", "turn", the SRV forms "_stun"/"_turn",
// numbered hosts ("stun1"), and hyphenated forms ("stun-eu", "eu-stun").
//
// This is the forced-direct guard generalised past the enumerated list.
// A preset wildcard is a claim about every name in a zone, and game
// publishers keep putting their NAT-traversal hosts inside the same
// zones as their storefronts — PlayStation's *.np.stun.playstation.net
// under *.playstation.net is the case that proved it live. Enumerating
// each publisher's STUN subtree only fixes the publishers someone has
// already debugged; the label is the invariant. A name that calls
// itself stun/turn speaks UDP 3478/3479 (or TURN's relay ports), which
// this TCP/SNI relay has no path for, so answering it with the node
// address removes NAT traversal instead of relaying it. Direct is the
// safe direction, exactly as for the enumerated groups: the name
// resolves to its real server and the binding request measures the
// subscriber's own NAT, which is the entire point of STUN.
//
// The match is deliberately label-exact (plus the numbered/hyphenated
// shapes above) so ordinary names that merely contain the letters —
// "stunning.example.com", "return.example.com" — are untouched.
//
// Round 78 splits the labels by how unambiguous they are. stun/turn
// (and every "_"-prefixed SRV form) name a UDP service wherever they
// appear, so they stay forced-direct in any zone: a publisher's STUN
// host outside every preset chaining into a proxied zone still has to
// teach its target direct. nat/ice/webrtc are ordinary words -- an
// ice.* or webrtc.* HTTPS/WSS signalling or account host in an
// unrelated zone is relayable traffic, and forcing it direct (with
// the AAAA sink, CNAME-chain learning and relay-admission veto that
// ride the forced-direct label) was a false positive. Those three
// now count only inside a zone a proxy preset actually claims
// (isWeakNATTraversalName, gated by the caller on the proxied
// lookup): inside a wildcarded game zone the round-64 reasoning
// still holds, outside it the name keeps its ordinary verdict.
func isNATTraversalName(domain string) bool {
	for _, label := range strings.Split(domain, ".") {
		if isNATTraversalLabel(label, true) {
			return true
		}
	}
	return false
}

// isWeakNATTraversalName is the nat/ice/webrtc half of the guard:
// real NAT-traversal naming inside a proxied preset zone, ordinary
// words anywhere else. The caller must gate it on the name actually
// proxying under a preset for this client.
func isWeakNATTraversalName(domain string) bool {
	for _, label := range strings.Split(domain, ".") {
		if isNATTraversalLabel(label, false) {
			return true
		}
	}
	return false
}

// isNATTraversalLabel matches one label against the strong bases
// (stun/turn, plus every SRV "_base" form) when strong is set, and
// against the weak bases (nat/ice/webrtc in their plain, numbered
// and hyphenated shapes) when it is not.
func isNATTraversalLabel(label string, strong bool) bool {
	for _, base := range []string{"stun", "turn", "nat", "ice", "webrtc"} {
		// SRV forms are strong for every base: an owner like
		// _webrtc._udp.… is a service-discovery name, not a
		// web host that happens to carry the word.
		if label == "_"+base {
			return strong
		}
		weak := base == "nat" || base == "ice" || base == "webrtc"
		if weak == strong {
			continue
		}
		if label == base {
			return true
		}
		if strings.HasPrefix(label, base+"-") || strings.HasSuffix(label, "-"+base) {
			return true
		}
		// Numbered hosts: stun1, turn2, stun01.
		if rest, ok := strings.CutPrefix(label, base); ok && rest != "" {
			numbered := true
			for _, r := range rest {
				if r < '0' || r > '9' {
					numbered = false
					break
				}
			}
			if numbered {
				return true
			}
		}
	}
	return false
}
