package web

import (
	"net"
	"net/url"
	"strings"

	"whiteprivatedns/internal/database"
)

// Secondary DNS must never be a public resolver (1.1.1.1, 8.8.8.8,
// …): a subscriber who sets it bypasses the service the moment the
// primary hiccups, and the gaming routing silently stops applying.
// The rule everywhere a Primary/Secondary pair is shown or stored
// (delivery card, portal + themes, bot, mini-app, API, node /
// reseller guide settings, install defaults and stored data read
// back), round 22: Secondary is a DIFFERENT proven address of
// the SAME node that serves this client, else empty (single-
// address delivery, honestly labelled on every network). It is never a
// repeat of the Primary (devices/networks reject the duplicate),
// never another node's address (that node does not serve this
// client), never the master panel's address handed to a reseller
// own-node buyer, and never a public resolver. Existing stored
// values that break the rule are corrected on read and on save.

// publicResolverIPs / publicResolverHosts are the well-known public
// resolvers that must never be handed out as this service's DNS.
var publicResolverIPs = map[string]bool{
	// Cloudflare
	"1.1.1.1": true, "1.0.0.1": true, "1.1.1.2": true, "1.0.0.2": true,
	"1.1.1.3": true, "1.0.0.3": true,
	"2606:4700:4700::1111": true, "2606:4700:4700::1001": true,
	"2606:4700:4700::1112": true, "2606:4700:4700::1002": true,
	"2606:4700:4700::1113": true, "2606:4700:4700::1003": true,
	// Google
	"8.8.8.8": true, "8.8.4.4": true,
	"2001:4860:4860::8888": true, "2001:4860:4860::8844": true,
	// Quad9
	"9.9.9.9": true, "149.112.112.112": true, "9.9.9.10": true,
	"149.112.112.10": true, "9.9.9.11": true, "149.112.112.11": true,
	"2620:fe::fe": true, "2620:fe::9": true,
	// OpenDNS / Cisco
	"208.67.222.222": true, "208.67.220.220": true,
	"208.67.222.123": true, "208.67.220.123": true,
	"2620:119:35::35": true, "2620:119:53::53": true,
	// AdGuard
	"94.140.14.14": true, "94.140.15.15": true,
	"94.140.14.15": true, "94.140.15.16": true,
	"2a10:50c0::ad1:ff": true, "2a10:50c0::ad2:ff": true,
	// CleanBrowsing
	"185.228.168.9": true, "185.228.169.9": true,
	"185.228.168.10": true, "185.228.169.10": true,
	"185.228.168.168": true, "185.228.169.168": true,
	// Comodo, Level3, Yandex, AliDNS, Baidu, DNS.SB, Control D,
	// NextDNS anycast, Mullvad, DNS.Watch, Neustar, SafeDNS
	"8.26.56.26": true, "8.20.247.20": true,
	"4.2.2.1": true, "4.2.2.2": true, "4.2.2.3": true,
	"4.2.2.4": true, "4.2.2.5": true, "4.2.2.6": true,
	"77.88.8.8": true, "77.88.8.1": true, "77.88.8.2": true,
	"77.88.8.3": true, "77.88.8.7": true,
	"223.5.5.5": true, "223.6.6.6": true, "180.76.76.76": true,
	"185.222.222.222": true, "45.11.45.11": true,
	"76.76.2.0": true, "76.76.10.0": true,
	"45.90.28.0": true, "45.90.30.0": true,
	"194.242.2.2": true, "84.200.69.80": true, "84.200.70.40": true,
	"156.154.70.1": true, "156.154.71.1": true,
	"195.46.39.39": true, "195.46.39.40": true,
	"1.2.4.8": true, "210.2.4.8": true, "114.114.114.114": true,
	"114.114.115.115": true,
}

var publicResolverHosts = []string{
	"cloudflare-dns.com", "one.one.one.one", "dns.google",
	"dns.quad9.net", "dns.adguard-dns.com", "doh.opendns.com",
	"dns.nextdns.io", "dns.controld.com", "doh.cleanbrowsing.org",
	"dns.alidns.com", "doh.pub", "dns.sb", "doh.dns.sb",
	"dns.mullvad.net", "common.dot.dns.yandex.net",
}

// isPublicResolver reports whether a stored/shown DNS value names a
// public resolver: a known anycast IP (with optional port/brackets)
// or a known public DoH/DoT hostname (bare or inside a URL).
func isPublicResolver(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	if v == "" {
		return false
	}
	if u, err := url.Parse(v); err == nil && u.Host != "" {
		v = u.Host
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	v = strings.Trim(v, "[]")
	if ip := net.ParseIP(v); ip != nil {
		return publicResolverIPs[ip.String()]
	}
	for _, h := range publicResolverHosts {
		if v == h || strings.HasSuffix(v, "."+h) {
			return true
		}
	}
	return false
}

// usableNodeIP returns the canonical IP when value is a real,
// publicly routable node address we may hand out as plain DNS:
// parseable, not loopback/unspecified/multicast, not private/LAN
// (RFC 1918, ULA), not link-local, not CGNAT shared space
// (100.64.0.0/10), not 0.0.0.0/8, and never a public resolver.
// A hostname is not a plain-DNS address and returns "".
func usableNodeIP(value string) string {
	v := strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	ip := net.ParseIP(strings.Trim(v, "[]"))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		// CGNAT 100.64.0.0/10 and "this network" 0.0.0.0/8 are
		// not addresses a subscriber can point DNS at.
		if ip4[0] == 0 || (ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127) {
			return ""
		}
	}
	if publicResolverIPs[ip.String()] {
		return ""
	}
	return ip.String()
}

// gatewayAdvertisable reports whether a gateway may be handed out
// as a client's DNS at all: enabled, and — for an external node —
// approved. A disabled ("خاموش") or unapproved node is never
// advertised, however good its stored IP looks. Heartbeat
// freshness is deliberately NOT required: the address is the only
// one that can serve the client, and the buyer-facing server
// status line already says online/offline honestly.
func gatewayAdvertisable(g *database.Gateway) bool {
	if g == nil || !g.Enabled {
		return false
	}
	if isInternalGateway(g) {
		return true
	}
	return g.ApprovalStatus == database.GatewayApproved
}

// gatewayDNSPair is the Primary/Secondary pair for ONE serving
// gateway: its first usable address, then a different alternate
// usable address of the same gateway, else an empty secondary.
// ("", "") when the gateway may not be advertised or has no
// usable address.
func gatewayDNSPair(g *database.Gateway) (primary, secondary string) {
	if !gatewayAdvertisable(g) {
		return "", ""
	}
	serverIP := usableNodeIP(g.ServerIP)
	reportedIP := usableNodeIP(g.LastReportedIP)
	reportedSecondary := usableNodeIP(g.LastReportedSecondaryIP)
	if reportedSecondary != "" {
		// The node is serving plain DNS on two addresses right
		// now: the current reported primary + the reported
		// secondary of the SAME gateway.
		primary = reportedIP
		if primary == "" || primary == reportedSecondary {
			primary = serverIP
		}
		if primary != "" && primary != reportedSecondary {
			return primary, reportedSecondary
		}
		return primary, ""
	}
	primary = serverIP
	if primary == "" {
		primary = reportedIP
	}
	if primary == "" {
		return "", ""
	}
	// Legacy alternate: the other proven address of this same
	// gateway (configured vs last reported), never a duplicate.
	for _, cand := range []string{reportedIP, serverIP} {
		if cand != "" && cand != primary {
			return primary, cand
		}
	}
	return primary, ""
}

// sanitizeSecondaryDNS resolves one stored Secondary value
// against the primary and the serving node's proven alternate
// address (round 22): only that distinct alternate survives.
// A duplicate of the primary, a public resolver, another
// node's address, a hostname or junk becomes the alternate
// when one exists, else "" (single-address delivery).
func sanitizeSecondaryDNS(primary, secondary, alternateIP string) string {
	p := usableNodeIP(primary)
	alt := usableNodeIP(alternateIP)
	if s := usableNodeIP(secondary); s != "" && s != p && alt != "" && s == alt {
		return s
	}
	if alt != "" && alt != p {
		return alt
	}
	return ""
}

// Honest single-address copy (round 22), shared by the bot
// delivery card and any surface without its own bundle.
const (
	singleDNSNoteFA = "این اشتراک فعلاً فقط یک آدرس DNS دارد (تک‌آدرس، نه جفت کامل). در همهٔ دستگاه‌ها و شبکه‌ها فقط Primary را وارد کنید و خانهٔ دوم را خالی بگذارید؛ Primary را تکرار نکنید و DNS عمومی یا آدرس دیگری نگذارید. اگر دستگاه یا شبکه‌ای خانهٔ دوم خالی را قبول نمی‌کند، فروشنده/مدیر باید آدرس دوم همان سرور را فعال کند."
	singleDNSNoteEN = "This subscription currently has only one DNS address (single-address, not a full pair). On every device and network enter only the Primary and leave the second field blank; do not repeat the Primary and do not enter a public DNS or any other address. If a device or network will not accept a blank second field, the seller/admin must enable a second address on the same server."
)

func singleDNSNote(lang string) string {
	if lang == "en" {
		return singleDNSNoteEN
	}
	return singleDNSNoteFA
}

// dnsPairStatus names the honest delivery state for API/UI:
// "pair" (two distinct addresses of the same node), "single"
// (only one address exists — do not claim a pair), "none".
func dnsPairStatus(primary, secondary string) string {
	if primary == "" {
		return "none"
	}
	if secondary == "" || secondary == primary {
		return "single"
	}
	return "pair"
}

// dnsPairResolver resolves Primary/Secondary for many clients
// against one snapshot of gateways + logical nodes, so list
// surfaces (mini-app subs, node list) never rescan the store per
// client (round 18, Go8).
type dnsPairResolver struct {
	gateways map[string]*database.Gateway
	nodes    map[string]*database.LogicalNode
	// modes: reseller id -> node mode, for the owner filter. An
	// own-mode reseller's client is only ever handed its own
	// gateway — the internal/master node an unassigned client
	// was migrated onto must not leak the master address into
	// an own-node shop (round 18, Go1/Go4).
	modes    map[string]string
	fallback string // master public IP, master-owned/no client only
	// fallbackSecondary is the built-in node's second address,
	// only while it really serves (round 22).
	fallbackSecondary string
}

func (ws *WebServer) newDNSPairResolver(fallbackPrimary string) *dnsPairResolver {
	r := &dnsPairResolver{
		gateways: map[string]*database.Gateway{},
		nodes:    map[string]*database.LogicalNode{},
		modes:    map[string]string{},
		fallback: fallbackPrimary,
	}
	if ws != nil && ws.settings != nil {
		r.fallbackSecondary = usableNodeIP(ws.settings.AdvertisedSecondaryIP())
	}
	if ws != nil && ws.db != nil {
		if gateways, err := ws.db.ListGateways(); err == nil {
			for i := range gateways {
				r.gateways[gateways[i].ID] = &gateways[i]
			}
		}
		if nodes, err := ws.db.ListLogicalNodes(""); err == nil {
			for i := range nodes {
				r.nodes[nodes[i].ID] = &nodes[i]
			}
		}
		if resellers, err := ws.db.ListResellers(); err == nil {
			for i := range resellers {
				r.modes[resellers[i].ID] = database.NormalizeNodeMode(resellers[i].NodeMode)
			}
		}
	}
	return r
}

// pair is the one Primary/Secondary resolution for a subscriber.
//
//   - Client assigned to a node: that node's pair only. Disabled /
//     unapproved / deleted node, or a disabled logical node, means
//     no address is advertised ("", "") — never a silent swap to
//     the master or another tenant's node.
//   - Reseller-owned client with no node (own-mode shop that never
//     added one): ("", ""). The master address must not leak into
//     an own-node shop's delivery.
//   - Master-owned client with no node, or no client (panel guide
//     values): the fallback (panel public IP) when it is a usable
//     plain-DNS address, with an empty Secondary. A hostname or
//     127.0.0.1 fallback is not plain DNS and yields ("", "").
func (r *dnsPairResolver) pair(client *database.Client) (string, string) {
	if client != nil && client.NodeID != "" {
		node := r.nodes[client.NodeID]
		if node == nil || !node.Enabled {
			return "", ""
		}
		g := r.gateways[node.GatewayID]
		if g == nil {
			return "", ""
		}
		// Owner filter, mode-aware: an own-mode reseller's
		// client only ever gets its own gateway (never the
		// master/internal node, never another reseller's); a
		// master-mode reseller's client only gets master
		// gateways. A missing reseller record fails closed.
		if client.OwnerResellerID != "" {
			switch r.modes[client.OwnerResellerID] {
			case database.NodeModeOwn:
				if g.OwnerResellerID != client.OwnerResellerID {
					return "", ""
				}
			case database.NodeModeMaster:
				if g.OwnerResellerID != "" {
					return "", ""
				}
			default:
				return "", ""
			}
		}
		return gatewayDNSPair(g)
	}
	if client != nil && client.OwnerResellerID != "" {
		return "", ""
	}
	if p := usableNodeIP(r.fallback); p != "" {
		if sec := usableNodeIP(r.fallbackSecondary); sec != "" && sec != p {
			return p, sec
		}
		return p, ""
	}
	return "", ""
}

// dnsPairForClient resolves one client's pair (single-client
// surfaces). fallbackPrimary is used only for master-owned /
// unassigned-master clients, and only when it is a usable
// plain-DNS IP.
func (ws *WebServer) dnsPairForClient(client *database.Client, fallbackPrimary string) (string, string) {
	if client == nil || client.NodeID == "" {
		// No node lookup needed for the fallback path.
		r := &dnsPairResolver{fallback: fallbackPrimary}
		if ws != nil && ws.settings != nil {
			r.fallbackSecondary = usableNodeIP(ws.settings.AdvertisedSecondaryIP())
		}
		return r.pair(client)
	}
	return ws.newDNSPairResolver(fallbackPrimary).pair(client)
}

// sanitizeGuideDNS corrects a gateway's stored guide pair in
// place: the primary must be a usable address of THIS gateway
// (a public resolver / private / hostname value falls back to the
// node's own IP), and the secondary follows the
// same-node-alternate-or-empty rule. No store scan: the pair is
// derived from the gateway record alone (round 18, Go8).
func (ws *WebServer) sanitizeGuideDNS(g *database.Gateway) {
	if g == nil {
		return
	}
	ownPrimary, ownSecondary := "", ""
	seen := map[string]bool{}
	for _, v := range []string{g.ServerIP, g.LastReportedIP, g.LastReportedSecondaryIP} {
		if ip := usableNodeIP(v); ip != "" && !seen[ip] {
			seen[ip] = true
			if ownPrimary == "" {
				ownPrimary = ip
			} else if ownSecondary == "" {
				ownSecondary = ip
			}
		}
	}
	// Round 20: a guide primary/public IP is kept only when it
	// IS one of this gateway's proven addresses; an arbitrary
	// typed IP falls back to the node's own address instead of
	// being advertised (as primary, or as the secondary via
	// the alternate slot).
	proven := func(v string) string {
		if ip := usableNodeIP(v); ip != "" && (ip == ownPrimary || ip == ownSecondary || ip == usableNodeIP(g.LastReportedSecondaryIP)) {
			return ip
		}
		return ownPrimary
	}
	g.GuidePrimary = proven(g.GuidePrimary)
	alternate := ""
	if sec := usableNodeIP(g.LastReportedSecondaryIP); sec != "" && sec != g.GuidePrimary {
		alternate = sec
	} else if g.GuidePrimary == ownPrimary {
		alternate = ownSecondary
	} else if g.GuidePrimary != "" {
		alternate = ownPrimary
	}
	if g.GuideSecondary != "" || g.GuidePrimary != "" {
		g.GuideSecondary = sanitizeSecondaryDNS(g.GuidePrimary, g.GuideSecondary, alternate)
	}
	if isPublicResolver(g.GuideDoHURL) {
		g.GuideDoHURL = ""
	}
	g.GuidePublicIP = proven(g.GuidePublicIP)
}
