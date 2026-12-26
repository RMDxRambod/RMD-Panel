package web

import (
	"net"
	"net/url"
	"sort"
	"strings"

	"whiteprivatedns/internal/database"
)

// Secondary DNS must never be a public resolver (1.1.1.1, 8.8.8.8,
// …): a subscriber who sets it bypasses the service the moment the
// primary hiccups, and the gaming routing silently stops applying.
// The rule everywhere a Primary/Secondary pair is shown or stored
// (delivery card, portal + themes, bot, mini-app, API, node /
// reseller guide settings, install defaults and stored data read
// back): Secondary is the second node's IP when there is one, and
// a repeat of the first node's IP when there is not. Existing
// stored public-resolver values are corrected on read and on save.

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

// usableNodeIP returns the canonical IP when value is a real node
// address we may hand out: parseable, not loopback/unspecified and
// never a public resolver.
func usableNodeIP(value string) string {
	v := strings.TrimSpace(value)
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	}
	ip := net.ParseIP(strings.Trim(v, "[]"))
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
		return ""
	}
	if publicResolverIPs[ip.String()] {
		return ""
	}
	return ip.String()
}

// sanitizeSecondaryDNS resolves one stored Secondary value against
// the primary and the second node's IP: a valid own secondary is
// kept; a public resolver / empty / invalid value is replaced by
// the second node, or by repeating the primary when there is none.
func sanitizeSecondaryDNS(primary, secondary, secondNodeIP string) string {
	if s := usableNodeIP(secondary); s != "" {
		return s
	}
	if s := strings.TrimSpace(secondary); s != "" && !isPublicResolver(s) &&
		net.ParseIP(strings.Trim(s, "[]")) == nil && !strings.ContainsAny(s, " \t/") {
		// An operator's own hostname secondary (their second node
		// by name) is theirs to keep.
		return s
	}
	if second := usableNodeIP(secondNodeIP); second != "" && second != usableNodeIP(primary) {
		return second
	}
	if p := usableNodeIP(primary); p != "" {
		return p
	}
	return strings.TrimSpace(primary)
}

// nodeIPsForOwner lists hand-out node IPs in a stable order for one
// owner scope ("" = master): the client's own node first when
// given, then the internal node (the panel's public IP), then the
// owner's other enabled+approved gateways by creation time.
// Public-resolver / loopback values in stored records are skipped,
// which is also the read-time correction for old data.
func (ws *WebServer) nodeIPsForOwner(owner string, client *database.Client) []string {
	var out []string
	seen := map[string]bool{}
	add := func(v string) {
		if ip := usableNodeIP(v); ip != "" && !seen[ip] {
			seen[ip] = true
			out = append(out, ip)
		}
	}
	if ws == nil || ws.db == nil {
		if ws != nil && ws.settings != nil {
			add(ws.settings.GetPublicIP())
		}
		return out
	}
	gateways, _ := ws.db.ListGateways()
	byID := map[string]*database.Gateway{}
	for i := range gateways {
		byID[gateways[i].ID] = &gateways[i]
	}
	if client != nil && client.NodeID != "" {
		if node, err := ws.db.GetLogicalNode(client.NodeID); err == nil && node != nil {
			if g := byID[node.GatewayID]; g != nil {
				add(g.ServerIP)
				add(g.LastReportedIP)
				if g.GuidePrimary != "" {
					add(g.GuidePrimary)
				}
			}
		}
	}
	// Internal node = this panel itself.
	if ws.settings != nil {
		add(ws.settings.GetPublicIP())
	}
	var rest []*database.Gateway
	for i := range gateways {
		g := &gateways[i]
		if g.OwnerResellerID != owner || !g.Enabled {
			continue
		}
		if !isInternalGateway(g) && g.ApprovalStatus != database.GatewayApproved {
			continue
		}
		rest = append(rest, g)
	}
	sort.Slice(rest, func(i, j int) bool {
		if rest[i].CreatedAt != rest[j].CreatedAt {
			return rest[i].CreatedAt < rest[j].CreatedAt
		}
		return rest[i].ID < rest[j].ID
	})
	for _, g := range rest {
		add(g.ServerIP)
		add(g.LastReportedIP)
	}
	return out
}

// dnsPairForClient is the one Primary/Secondary resolution for a
// subscriber: first node IP, then the second node's IP or a repeat
// of the first. fallbackPrimary (settings public IP / request host
// on the portal) is used only when no node IP is known, and never
// when it names a public resolver.
func (ws *WebServer) dnsPairForClient(client *database.Client, fallbackPrimary string) (string, string) {
	owner := ""
	if client != nil {
		owner = client.OwnerResellerID
	}
	ips := ws.nodeIPsForOwner(owner, client)
	primary := ""
	if len(ips) > 0 {
		primary = ips[0]
	}
	if primary == "" {
		if p := usableNodeIP(fallbackPrimary); p != "" {
			primary = p
		} else if fb := strings.TrimSpace(fallbackPrimary); fb != "" && !isPublicResolver(fb) {
			primary = fb
		}
	}
	secondary := primary
	for _, ip := range ips {
		if ip != primary {
			secondary = ip
			break
		}
	}
	return primary, secondary
}

// secondNodeIPForGateway finds another node's IP for the same
// owner (guide-settings correction), or "" when this gateway is
// the only node.
func (ws *WebServer) secondNodeIPForGateway(g *database.Gateway) string {
	if g == nil {
		return ""
	}
	own := usableNodeIP(g.ServerIP)
	if own == "" {
		own = usableNodeIP(g.GuidePrimary)
	}
	for _, ip := range ws.nodeIPsForOwner(g.OwnerResellerID, nil) {
		if ip != own {
			return ip
		}
	}
	return ""
}

// sanitizeGuideDNS corrects a gateway's stored guide pair in
// place: a public-resolver primary falls back to the node's own
// IP, and the secondary follows the second-node-or-repeat rule.
func (ws *WebServer) sanitizeGuideDNS(g *database.Gateway) {
	if g == nil {
		return
	}
	if isPublicResolver(g.GuidePrimary) {
		g.GuidePrimary = usableNodeIP(g.ServerIP)
		if g.GuidePrimary == "" {
			g.GuidePrimary = usableNodeIP(g.LastReportedIP)
		}
	}
	primary := g.GuidePrimary
	if primary == "" {
		primary = usableNodeIP(g.ServerIP)
	}
	if g.GuideSecondary != "" || primary != "" {
		g.GuideSecondary = sanitizeSecondaryDNS(primary, g.GuideSecondary, ws.secondNodeIPForGateway(g))
	}
	if isPublicResolver(g.GuideDoHURL) {
		g.GuideDoHURL = ""
	}
	if isPublicResolver(g.GuidePublicIP) {
		g.GuidePublicIP = usableNodeIP(g.ServerIP)
	}
}
