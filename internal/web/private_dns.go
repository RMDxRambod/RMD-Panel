package web

import (
	"encoding/json"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// The one Private DNS / DoT / DoH contract (1.0.69).
//
// handleSubDataAPI, the subscription HTML page, dohURL and the
// Connect Guide all read this single resolution, so they can never
// disagree about the hostname, the DoH URL or readiness again.
//
// Rules:
//   - dot_domain wins over the panel domain; with dot_domain empty
//     the panel domain (or, in IP mode, the panel IP for DoH only)
//     is the transport name.
//   - The hostname is advertised ONLY with a valid certificate
//     (in date, covering the name, not self-signed) AND a ready
//     DoT listener. Expired/non-covering/missing certificates and
//     a down listener report their status and advertise nothing.
//   - A reseller's buyer never sees a master domain: only the
//     reseller's own subscription domain (when it is the transport
//     name) or their own node's ACME domain may be advertised.
//   - DoH is https://<host>:8443/dns-query unless a valid public
//     override (PublicDoHURL / node GuideDoHURL) is configured; a
//     configured DoH port replaces 8443, 443 is omitted.
type privateDNSContract struct {
	Hostname      string `json:"private_dns_hostname"`
	Ready         bool   `json:"private_dns_ready"`
	CertStatus    string `json:"private_dns_cert_status"`
	CertExpiresAt string `json:"private_dns_cert_expires_at,omitempty"`
	DoTReady      bool   `json:"dot_ready"`
	DoHReady      bool   `json:"doh_ready"`
	DoHURL        string `json:"doh_url"`
	// Round 37: configured-but-unverified values ride in
	// separate fields; Hostname/DoHURL stay empty until
	// ready so no consumer mistakes them for ready.
	HostnameConfigured string `json:"private_dns_hostname_configured,omitempty"`
	HostnameUnverified bool   `json:"private_dns_hostname_unverified,omitempty"`
	DoHURLConfigured   string `json:"doh_url_configured,omitempty"`
	DoHURLUnverified   bool   `json:"doh_url_unverified,omitempty"`
	PanelEgressBlocked bool   `json:"panel_egress_blocked,omitempty"`
	// Round 29: how readiness was verified, said out loud.
	// "verified" = the panel's external probe proved it;
	// "inconclusive" = ready rests on an inconclusive
	// external check; "internal_probe_only" = the internal
	// node's own probe. The latter two carry Warning: ready
	// is NOT verified from outside.
	ExternalVerification string `json:"external_verification,omitempty"`
	Warning              string `json:"private_dns_warning,omitempty"`
}

// Bilingual ready-but-unverified warnings (round 29). Every
// surface that can say "ready" on an inconclusive or
// internal-only basis must carry one of these verbatim.
const (
	warningInconclusiveFA = "هشدار: راستی‌آزمایی خارجی از این پنل ممکن نبود (از این پنل قابل راستی‌آزمایی نیست)؛ آماده‌بودن بر پایهٔ تست داخلی تازهٔ خود نود است، نه بررسی بیرونی موفق، و از بیرون تأیید نشده است؛ ممکن است از شبکهٔ مشتری وصل نشود."
	warningInconclusiveEN = "Warning: external verification from this panel was inconclusive (cannot be verified from this panel); readiness rests on the node's fresh internal probe, not on a successful outside check, and is not verified from outside; it may not connect from the customer's network."
	warningInternalOnlyFA = "هشدار: آماده‌بودن بر پایهٔ probe داخلی همین سرور است و از بیرون تأیید نشده است؛ ممکن است از شبکهٔ مشتری وصل نشود."
	warningInternalOnlyEN = "Warning: readiness is based on this server's internal probe only and is not verified from outside; it may not connect from the customer's network."
)

func inconclusiveWarning() string { return warningInconclusiveFA + " " + warningInconclusiveEN }
func internalOnlyWarning() string { return warningInternalOnlyFA + " " + warningInternalOnlyEN }

// gatewayExternalVerification classifies a gateway's ready
// basis for the reseller/admin views (round 29): the same
// verdict the contract reports, from the same stored fields.
// Round 43: inconclusive takes precedence over ok. The
// external probe may now store ok=true WITH
// inconclusive=true (panel could not dial the node port, but
// the public record was verified via both DoH providers on
// 443 and ready rests on the node's fresh internal probe
// plus that record); reading ok first would label that
// "verified" -- a claimed external dial success that never
// happened. Only ok=true with inconclusive=false is verified.
func gatewayExternalVerification(g *database.Gateway, dotReady bool) (string, string) {
	if g == nil {
		return "", ""
	}
	if g.ExternalDoTInconclusive {
		return "inconclusive", inconclusiveWarning()
	}
	if g.ExternalDoTProbeOK {
		return "verified", ""
	}
	return "", ""
}

func (ws *WebServer) dohPort() int {
	ws.dnsMu.RLock()
	defer ws.dnsMu.RUnlock()
	if ws.dnsCfg != nil && ws.dnsCfg.DoHPort >= 1 && ws.dnsCfg.DoHPort <= 65535 {
		return ws.dnsCfg.DoHPort
	}
	return 8443
}

func (ws *WebServer) dotPort() int {
	ws.dnsMu.RLock()
	defer ws.dnsMu.RUnlock()
	if ws.dnsCfg != nil && ws.dnsCfg.DoTPort >= 1 && ws.dnsCfg.DoTPort <= 65535 {
		return ws.dnsCfg.DoTPort
	}
	return 853
}

func dohURLForHost(host string, port int) string {
	if host == "" {
		return ""
	}
	if strings.Contains(host, ":") && net.ParseIP(host) != nil {
		host = "[" + host + "]"
	}
	if port == 443 {
		return "https://" + host + "/dns-query"
	}
	if port < 1 || port > 65535 {
		port = 8443
	}
	return "https://" + host + ":" + strconv.Itoa(port) + "/dns-query"
}

// validDoHOverride: a configured public DoH edge URL may replace
// the direct :8443 address only when it is a clean HTTPS
// /dns-query URL and not a public resolver / placeholder.
func validDoHOverride(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" || !validPublicDoHURL(raw) || isPublicResolver(raw) {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || isExampleHost(u.Hostname()) {
		return ""
	}
	// Round 28: a private/LAN address is not a public edge —
	// advertising https://192.168.x.x/dns-query (or 10/8,
	// loopback, link-local, CGNAT, ULA, a LAN-only name, or an
	// inet_aton-encoded form clients resolve as one) hands
	// subscribers an address only reachable inside someone's
	// network. Only a genuinely public IP literal passes; a
	// public hostname is unaffected.
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if ip := net.ParseIP(host); ip != nil {
		if !coredns.IsPublicProbeIP(ip) {
			return ""
		}
	} else if isLANHostname(host) || isNumericHostForm(host) {
		return ""
	}
	return raw
}

// isLANHostname: names that only resolve inside a local network.
func isLANHostname(host string) bool {
	if host == "localhost" {
		return true
	}
	for _, suffix := range []string{".localhost", ".local", ".lan", ".home", ".internal", ".intranet", ".corp"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// isNumericHostForm catches inet_aton-style literals net.ParseIP
// rejects but browsers/clients accept as IPs (2130706433,
// 0x7f000001, 0177.0.0.1, 127.1): every label numeric or hex.
// A real public dotted quad already parsed above; anything else
// numeric is not a hostname we may advertise.
func isNumericHostForm(host string) bool {
	if host == "" {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" {
			return false
		}
		if strings.HasPrefix(label, "0x") {
			if len(label) == 2 {
				return false
			}
			label = label[2:]
			for _, r := range label {
				if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
					return false
				}
			}
			continue
		}
		for _, r := range label {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

func (ws *WebServer) publicDoHOverride() string {
	ws.dnsMu.RLock()
	defer ws.dnsMu.RUnlock()
	if ws.dnsCfg == nil {
		return ""
	}
	return validDoHOverride(ws.dnsCfg.PublicDoHURL)
}

// clientGateway resolves the external gateway serving a client,
// with the same owner filter dnsPairResolver applies. nil for the
// internal/default node or an unassigned client.
func (ws *WebServer) clientGateway(client *database.Client) *database.Gateway {
	if client == nil || client.NodeID == "" || ws.db == nil {
		return nil
	}
	r := ws.newDNSPairResolver("")
	node := r.nodes[client.NodeID]
	if node == nil || !node.Enabled {
		return nil
	}
	g := r.gateways[node.GatewayID]
	if g == nil || isInternalGateway(g) || !gatewayAdvertisable(g) {
		return nil
	}
	if client.OwnerResellerID != "" {
		switch r.modes[client.OwnerResellerID] {
		case database.NodeModeOwn:
			if g.OwnerResellerID != client.OwnerResellerID {
				return nil
			}
		case database.NodeModeMaster:
			if g.OwnerResellerID != "" {
				return nil
			}
		default:
			return nil
		}
	}
	return g
}

// privateDNSForClient resolves the contract for one subscriber
// (nil client = the panel's own Guide values).
func (ws *WebServer) privateDNSForClient(client *database.Client) privateDNSContract {
	out := privateDNSContract{CertStatus: service.CertStatusUnavailable}
	resellerOwned := client != nil && client.OwnerResellerID != ""
	master := ws.masterDomains()

	// External node: the node's own ACME domain + its reported
	// transport state. The node validates expiry/coverage before
	// reporting available/running (nodeagent/transports.go).
	if g := ws.clientGateway(client); g != nil {
		// Round 20: the node-reported SHARED hostname wins
		// over this panel's requested name (multi-panel
		// gateway: one hostname + certificate everywhere).
		host := ws.gatewayDotHostname(g)
		if host == "" || isIPLiteral(host) {
			out.CertStatus = service.CertStatusMissing
			return out
		}
		if resellerOwned && isMasterDomainHost(master, host) {
			return out // never leak a master domain to a reseller buyer
		}
		if resellerOwned && host == ws.rawResellerSubDomain(client) {
			// Legacy mix: the subscription subdomain was
			// registered as the DoT hostname. Never advertise
			// it as Private DNS; the reseller must set a
			// separate hostname (acme-set now refuses this).
			out.CertStatus = service.CertStatusMissing
			return out
		}
		if g.CertNotAfter > 0 {
			out.CertExpiresAt = time.Unix(g.CertNotAfter, 0).UTC().Format(time.RFC3339)
		}
		// Round 20: a stale heartbeat report is not proof
		// the listener still serves — ready requires the
		// report to be fresh, or the page advertises a
		// hostname whose port refuses connections.
		certValid := g.TransportsAvail && g.CertNotAfter > time.Now().Unix() &&
			gatewayHeartbeatFresh(g, time.Now().Unix())
		switch {
		case g.CertNotAfter > 0 && g.CertNotAfter <= time.Now().Unix():
			out.CertStatus = service.CertStatusExpired
		case !certValid:
			out.CertStatus = service.CertStatusMissing
		default:
			out.CertStatus = service.CertStatusValid
		}
		out.DoTReady = certValid && gatewayDoTOnStandardPort(g) && boolOrDefault(g.DoTEnabled, true) && g.DoTRunning && g.DoTProbeOK && probeFreshAt(g.ProbeCheckedAt, time.Now().Unix()) && g.ExternalDoTProbeOK && externalProbeFresh(g, time.Now().Unix())
		out.DoHReady = certValid && boolOrDefault(g.DoHEnabled, true) && g.DoHRunning && g.DoHProbeOK && probeFreshAt(g.ProbeCheckedAt, time.Now().Unix()) && g.ExternalDoHProbeOK && externalProbeFresh(g, time.Now().Unix())
		// Round 29: ready on an inconclusive external check
		// says so explicitly, in the contract itself.
		// Round 43: ready requires External*ProbeOK, and the
		// probe may store ok=true together with
		// inconclusive=true (panel could not dial the node
		// port, public record verified on 443, ready rests
		// on the fresh internal probe + record). The old
		// "!ExternalOK && inconclusive" condition could
		// never fire beside a ready verdict, so that shape
		// read plain "verified" -- a false external-dial
		// claim. Inconclusive beside ready is the warning
		// case, whatever ok says.
		switch {
		case (out.DoTReady && g.ExternalDoTInconclusive) ||
			(out.DoHReady && g.ExternalDoHInconclusive):
			out.ExternalVerification = "inconclusive"
			out.Warning = inconclusiveWarning()
			out.PanelEgressBlocked = externalProbeFresh(g, time.Now().Unix())
		case out.DoTReady || out.DoHReady:
			out.ExternalVerification = "verified"
		}
		if certValid && !out.DoTReady && !out.DoHReady {
			out.CertStatus = service.CertStatusListenerDown
		}
		// Round 37 (host parity): a fresh internal probe +
		// valid cert exposes the configured hostname (separate
		// unverified field) even when this
		// panel's egress path to the node is filtered (live:
		// the node answered DoT/DoH from outside while the
		// buyer saw only "—"). Ready still requires the
		// external verdict; the warning names the exact
		// panel-to-node fault instead of claiming success.
		internalDoT := certValid && gatewayDoTOnStandardPort(g) && boolOrDefault(g.DoTEnabled, true) && g.DoTRunning && g.DoTProbeOK && probeFreshAt(g.ProbeCheckedAt, time.Now().Unix())
		internalDoH := certValid && boolOrDefault(g.DoHEnabled, true) && g.DoHRunning && g.DoHProbeOK && probeFreshAt(g.ProbeCheckedAt, time.Now().Unix())
		if internalDoT {
			out.HostnameConfigured = host
			out.HostnameUnverified = !out.DoTReady
		}
		if out.DoTReady {
			out.Hostname = host
			out.Ready = true
		}
		if (internalDoT && !out.DoTReady) || (internalDoH && !out.DoHReady) {
			if out.ExternalVerification == "" {
				out.ExternalVerification = "panel_to_node_failed"
			}
			out.PanelEgressBlocked = externalProbeFresh(g, time.Now().Unix()) && (g.ExternalDoTInconclusive || g.ExternalDoHInconclusive)
			// Round 43: never overwrite the inconclusive
			// warning of a sibling transport that IS ready
			// on the internal-probe + verified-record basis
			// (ok+inconclusive); its basis must stay explicit.
			if out.ExternalVerification != "inconclusive" {
				out.Warning = "هشدار: نود سالم گزارش می‌دهد و نام میزبان تنظیم شده است، ولی تست اتصال این پنل به نود ناموفق بود و آماده‌بودن از اینجا تأیید نشده است؛ ممکن است از شبکهٔ مشتری کار کند. Warning: the node reports healthy and the hostname is set, but this panel's connection test to the node failed, so readiness is not verified from here; it may still work from the customer's network."
			}
		}
		// Round 27: unprobed override never replaces a
		// probe-proven direct DoH URL.
		if override := validDoHOverride(g.GuideDoHURL); override != "" && !out.DoHReady &&
			!(resellerOwned && isMasterDomainHost(master, mustHostname(override))) &&
			!(resellerOwned && mustHostname(override) == ws.rawResellerSubDomain(client)) {
			out.DoHURLConfigured = override
			out.DoHURLUnverified = true
		} else if internalDoH {
			dohPort := g.DoHPort
			if dohPort < 1 || dohPort > 65535 {
				dohPort = 8443
			}
			out.DoHURLConfigured = dohURLForHost(host, dohPort)
			out.DoHURLUnverified = !out.DoHReady
			if out.DoHReady {
				out.DoHURL = out.DoHURLConfigured
			}
		}
		return out
	}

	// Internal/default node (or unassigned master client).
	// A reseller-owned client with an assigned-but-unusable node
	// must not fall back to the master transport name.
	if client != nil && client.NodeID != "" && client.NodeID != database.DefaultInternalNodeID {
		return out
	}
	dotDomain := ""
	if ws.tlsSettings != nil {
		dotDomain = realHost(ws.tlsSettings.GetDoTDomain())
	}
	host := dotDomain
	holder := ws.dotCertHolder
	if host == "" {
		host = ws.effectivePanelDomain()
		ws.certHolderMu.Lock()
		holder = ws.certHolder
		ws.certHolderMu.Unlock()
	}
	ipHost := ""
	if host == "" {
		// IP mode: DoH can ride the IP certificate; Android
		// Private DNS cannot take an IP, so no hostname.
		ipHost = usableNodeIP(ws.settings.GetPublicIP())
		host = ipHost
		ws.certHolderMu.Lock()
		holder = ws.certHolder
		ws.certHolderMu.Unlock()
	}
	if host == "" {
		out.CertStatus = service.CertStatusMissing
		// A valid public DoH override is an external edge the
		// operator configured; it stands even before a local
		// certificate exists (but never leaks a master name to a
		// reseller buyer).
		if override := ws.publicDoHOverride(); override != "" &&
			!(resellerOwned && isMasterDomainHost(master, mustHostname(override))) {
			out.DoHURL = override
		}
		return out
	}
	if resellerOwned {
		// A reseller buyer only ever sees the reseller's own
		// domain, and only when the transport certificate
		// actually covers it (e.g. a multi-SAN pair) and the
		// listener is ready. The master transport name —
		// panel domain or dot_domain — never leaks here.
		own := ws.resellerSubDomain(client)
		if own == "" {
			if override := ws.publicDoHOverride(); override != "" &&
				!isMasterDomainHost(master, mustHostname(override)) {
				out.DoHURL = override
			}
			return out
		}
		host = own
		ipHost = ""
	}
	out.CertStatus = holder.Status(host)
	if leaf := holder.Leaf(); leaf != nil {
		out.CertExpiresAt = leaf.NotAfter.UTC().Format(time.RFC3339)
	}
	certValid := out.CertStatus == service.CertStatusValid
	dohRunning, dotRunning, _ := false, false, false
	if ws.transportState != nil {
		dohRunning, dotRunning, _ = ws.transportState()
	}
	// Round 34: Private DNS ready only on TCP 853, internal
	// node included (a custom DoT port cannot be typed into
	// Android Private DNS).
	out.DoTReady = certValid && dotRunning && ipHost == "" &&
		ws.dotPort() == 853
	out.DoHReady = certValid && dohRunning
	// Round 29: the internal node's ready rests on its own
	// probe of ONE hostname. A different name — above all a
	// reseller's hostname on the internal node — was never
	// probed and must not be declared ready on that verdict.
	if ipHost == "" && ws.transportProbe != nil {
		probe := ws.transportProbe()
		if !strings.EqualFold(strings.TrimSpace(probe.Hostname), host) ||
			!probeFreshAt(probe.CheckedAt, time.Now().Unix()) {
			out.DoTReady, out.DoHReady = false, false
		} else {
			if !probe.DoTOK {
				out.DoTReady = false
			}
			if !probe.DoHOK {
				out.DoHReady = false
			}
		}
	} else if ipHost == "" && resellerOwned {
		// No probe hook wired: a reseller hostname's readiness
		// is unproven, so it is not declared ready.
		out.DoTReady, out.DoHReady = false, false
	}
	if out.DoTReady || out.DoHReady {
		// Internal ready is internal-probe-only by
		// construction: say it is not verified from outside.
		out.ExternalVerification = "internal_probe_only"
		out.Warning = internalOnlyWarning()
	}
	if certValid && !out.DoTReady && !out.DoHReady {
		out.CertStatus = service.CertStatusListenerDown
	}
	if out.DoTReady {
		out.Hostname = host
		out.Ready = true
	}
	if override := ws.publicDoHOverride(); override != "" && !out.DoHReady &&
		!(resellerOwned && isMasterDomainHost(master, mustHostname(override))) {
		out.DoHURLConfigured = override
		out.DoHURLUnverified = true
	} else if out.DoHReady {
		out.DoHURL = dohURLForHost(host, ws.dohPort())
	}
	return out
}

func mustHostname(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// dnsTestResult is the honest connection-test payload: the last
// query this resolver actually saw from the subscriber's IP or
// account, whether the current IP is registered, and whether the
// encrypted transports are ready. It never claims all device
// traffic passes here.
type dnsTestResult struct {
	Seen       bool   `json:"seen"`
	LastSeenAt string `json:"last_seen_at,omitempty"`
	Protocol   string `json:"protocol,omitempty"`
	// LastAction is the matcher action of that last query
	// (round 83), when the sighting source carries it.
	LastAction      string `json:"last_action,omitempty"`
	SourceIP        string `json:"source_ip,omitempty"`
	MatchedBy       string `json:"matched_by,omitempty"`
	CurrentIP       string `json:"current_ip"`
	IPRegistered    bool   `json:"ip_registered"`
	PrivateDNSReady bool   `json:"private_dns_ready"`
	DoTReady        bool   `json:"dot_ready"`
	DoHReady        bool   `json:"doh_ready"`
	CertStatus      string `json:"cert_status"`
	// Round 29: same verification basis + warning as the
	// contract, so the connection test cannot read as
	// externally proven when it is not.
	ExternalVerification string `json:"external_verification,omitempty"`
	Warning              string `json:"private_dns_warning,omitempty"`
	// Plain UDP/TCP 53 path: verified only on the panel's
	// fresh external probe; inconclusive carries the
	// warning in Diagnosis. RefusedSeen means a fresh
	// REFUSED from this buyer's own current/registered IP
	// was reported by the node — the exact cause (IP
	// mismatch / not yet synced) is in Diagnosis, and
	// NextSteps is the precise next action when no fresh
	// query was seen. Another buyer's refused IP is never
	// shown: matching is by this buyer's own addresses.
	PlainDNSVerified     bool     `json:"plain_dns_verified"`
	PlainDNSInconclusive bool     `json:"plain_dns_inconclusive,omitempty"`
	RefusedSeen          bool     `json:"refused_seen,omitempty"`
	Diagnosis            string   `json:"diagnosis,omitempty"`
	NextSteps            []string `json:"next_steps,omitempty"`
	Scope                string   `json:"scope"` // always "last_query_only"
}

func (ws *WebServer) dnsTestForClient(client *database.Client, currentIP string, contract privateDNSContract) dnsTestResult {
	return ws.dnsTestForClientLang(client, currentIP, contract, "")
}

// dnsTestForClientLang renders Diagnosis/NextSteps in one
// language ("fa"/"en"); "" keeps the bilingual API text. The
// portal first paint and its refresh pass the page language
// so an English portal never shows Persian (and vice versa).
func (ws *WebServer) dnsTestForClientLang(client *database.Client, currentIP string, contract privateDNSContract, lang string) dnsTestResult {
	pick := func(fa, en string) string {
		switch lang {
		case "fa":
			return fa
		case "en":
			return en
		default:
			return fa + " / " + en
		}
	}
	out := dnsTestResult{
		CurrentIP:            currentIP,
		IPRegistered:         portalIPBound(client.AllowedIPs, currentIP),
		PrivateDNSReady:      contract.Ready,
		DoTReady:             contract.DoTReady,
		DoHReady:             contract.DoHReady,
		CertStatus:           contract.CertStatus,
		ExternalVerification: contract.ExternalVerification,
		Warning:              contract.Warning,
		Scope:                "last_query_only",
	}
	ips := append([]string{currentIP}, client.AllowedIPs...)
	var best service.LastSeenQuery
	found := false
	if ws.stats != nil {
		best, found = ws.stats.LastSeenFor(client.Name, ips)
	}
	// External node: its heartbeat recent-query batch is the only
	// sighting the panel has. Same attribution rule: source IP
	// must be the current/registered address.
	if g := ws.clientGateway(client); g != nil && g.RecentQueriesJSON != "" {
		var rows []struct {
			Timestamp   string `json:"timestamp"`
			ClientIP    string `json:"client_ip"`
			AccountName string `json:"account_name"`
			Protocol    string `json:"protocol"`
			Action      string `json:"action"`
		}
		if json.Unmarshal([]byte(g.RecentQueriesJSON), &rows) == nil {
			allowed := map[string]bool{}
			for _, ip := range ips {
				if n := normalizeSeenIPWeb(ip); n != "" {
					allowed[n] = true
				}
			}
			for _, row := range rows {
				ip := normalizeSeenIPWeb(row.ClientIP)
				if ip == "" || !allowed[ip] {
					continue
				}
				at, err := time.Parse(time.RFC3339, row.Timestamp)
				if err != nil {
					continue
				}
				if !found || at.After(best.At) {
					matched := "ip"
					if row.AccountName == client.Name {
						matched = "account"
					}
					best = service.LastSeenQuery{ClientIP: ip, AccountName: row.AccountName, Protocol: row.Protocol, Action: row.Action, At: at, MatchedBy: matched}
					found = true
				}
			}
		}
	}
	// Round 83: the per-account last-plain-query summary
	// the node reports in client usage. On a busy gateway
	// the buyer's row fell out of the 50-row recent batch
	// before the heartbeat and the test read "never seen"
	// for a working subscription. Same attribution fence:
	// the summary's source must be a current/registered
	// address of THIS buyer.
	if client.LastPlainQueryAt > 0 {
		if ip := normalizeSeenIPWeb(client.LastPlainQueryIP); ip != "" {
			for _, own := range ips {
				if normalizeSeenIPWeb(own) == ip {
					at := time.Unix(client.LastPlainQueryAt, 0)
					if !found || at.After(best.At) {
						best = service.LastSeenQuery{
							ClientIP: ip, AccountName: client.Name,
							Protocol: client.LastPlainQueryProtocol,
							Action:   client.LastPlainQueryAction,
							At:       at, MatchedBy: "account",
						}
						found = true
					}
					break
				}
			}
		}
	}
	if found {
		out.Seen = true
		out.LastSeenAt = best.At.UTC().Format(time.RFC3339)
		out.Protocol = best.Protocol
		out.LastAction = best.Action
		out.SourceIP = best.ClientIP
		out.MatchedBy = best.MatchedBy
	}
	// Plain-path verdict + refused diagnosis + exact next
	// steps. Fresh means the same 10-minute window the
	// portal uses for a seen query.
	now := time.Now().Unix()
	if g := ws.clientGateway(client); g != nil {
		verified, inconclusive, _ := plainDNSVerdict(g, now)
		out.PlainDNSVerified = verified
		out.PlainDNSInconclusive = inconclusive
		if rep, ok := gatewayPlainReport(g); ok &&
			rep.LastRefusedAt > now-600 && rep.LastRefusedAt <= now+300 {
			refusedIP := normalizeSeenIPWeb(rep.LastRefusedIP)
			own := map[string]bool{}
			for _, ip := range ips {
				if n := normalizeSeenIPWeb(ip); n != "" {
					own[n] = true
				}
			}
			if refusedIP != "" && own[refusedIP] {
				out.RefusedSeen = true
				if out.IPRegistered && refusedIP == normalizeSeenIPWeb(currentIP) {
					out.Diagnosis = pick("کوئری شما به نود رسید ولی رد شد (REFUSED): IP فعلی شما ثبت شده است، پس یا ثبت IP هنوز به نود نرسیده (سینک) یا اشتراک/نود فعال نیست.", "Your query reached the node but was refused (REFUSED): your current IP is registered, so the registration has not synced to the node yet, or the subscription/node is not active.")
				} else {
					out.Diagnosis = pick("کوئری شما به نود رسید ولی رد شد (REFUSED) چون IP مبدأ کوئری با IP ثبت‌شده روی اشتراک یکی نیست: با همان اینترنتی که استفاده می‌کنید (دیتا یا وای‌فای) در همین صفحه «ثبت IP من» را بزنید.", "Your query reached the node but was refused (REFUSED) because the query source IP does not match the IP registered on the subscription: tap Register my IP on this page over the same internet you will use.")
				}
			}
		}
	}
	if !out.Seen {
		if out.Diagnosis == "" {
			out.Diagnosis = pick("هنوز کوئری تازه‌ای از IP/حساب شما دیده نشده است.", "No fresh query from your IP/account has been seen yet.")
		}
		out.NextSteps = []string{
			pick("با همان اینترنتی که استفاده می‌کنید (برای دیتا: وای‌فای خاموش) همین لینک اشتراک را باز کنید و «ثبت IP من» را بزنید.", "Open this subscription link on the same internet you will use (Wi-Fi off for mobile data) and tap Register my IP."),
			pick("در DNS Changer فقط DNS اول را IP نود بالای همین صفحه بگذارید، خانهٔ دوم (Secondary) را همیشه خالی بگذارید و Start را بزنید؛ Private DNS گوشی روی «خودکار» (Automatic) باشد و VPN خاموش باشد.", "In DNS Changer put only the node IP above as the first DNS, always leave the second (Secondary) field empty, and tap Start; keep the phone Private DNS on Automatic and turn any VPN off."),
			pick("حدود ۳۰ تا ۶۰ ثانیه صبر کنید تا ثبت IP به نود برسد (سینک)، یک سایت یا بازی باز کنید و دوباره تست بزنید.", "Wait about 30-60 seconds for the IP registration to sync to the node, open a site or game, then test again."),
		}
		if out.PlainDNSInconclusive {
			out.NextSteps = append(out.NextSteps,
				pick("هشدار: مسیر ساده (DNS Changer) از این پنل بیرونی تأیید نشده است (بررسی قطعی نبود)؛ اگر بعد از این قدم‌ها وصل نشد به فروشنده پیام بدهید.", "Warning: the plain DNS Changer path is not verified from this panel (the outside check was inconclusive); if it still does not connect after these steps, message the seller."))
		}
	}
	return out
}

func normalizeSeenIPWeb(ip string) string {
	ip = strings.TrimSpace(ip)
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}
	parsed := net.ParseIP(strings.Trim(ip, "[]"))
	if parsed == nil {
		return ""
	}
	return parsed.String()
}
