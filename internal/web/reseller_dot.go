package web

import (
	"fmt"
	"strings"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Round 20: a reseller's subscription subdomain and the DoT /
// Private-DNS hostname are different names with different jobs.
// The subscription subdomain serves the panel/portal; the DoT
// hostname must resolve (A record) to the node itself so Android
// Private DNS reaches the node's :853 listener and the node can
// prove HTTP-01 from its own :80. Mixing them broke issuance and
// leaked the wrong name to buyers, so acme-set validates the
// hostname server-side, before any mutation, with a clear Persian
// error.

type dotDNSRecord struct {
	Type  string `json:"type"`
	Name  string `json:"name"`
	Value string `json:"value"`
}

// gatewayDotHostname is the hostname this panel may show for a
// gateway's shared DoT listener: the node-reported shared name
// wins (it is the same truth in every panel of a multi-panel
// gateway), else the name this panel requested. A master-domain
// family name is never shown on a reseller-owned gateway.
func (ws *WebServer) gatewayDotHostname(g *database.Gateway) string {
	if g == nil {
		return ""
	}
	host, err := normalizeResellerSubDomain(g.TransportHostname)
	if err != nil || host == "" {
		host, err = normalizeResellerSubDomain(g.ACMEDomain)
		if err != nil {
			return ""
		}
	}
	if host == "" {
		return ""
	}
	if g.OwnerResellerID != "" && isMasterDomainHost(ws.masterDomains(), host) {
		return ""
	}
	return host
}

// gatewayHeartbeatFresh reports whether the last heartbeat is
// recent enough to believe the reported transport state. A stale
// report must never read as "DoT running" (round 20 live check:
// the panel showed running while :8443 refused connections).
func gatewayHeartbeatFresh(g *database.Gateway, now int64) bool {
	if g == nil || g.LastHeartbeatAt <= 0 {
		return false
	}
	age := now - g.LastHeartbeatAt
	return age >= -300 && age <= nodeOnlineWindowSeconds
}

// gatewayDotReady is the honest ready verdict for one gateway:
// valid unexpired certificate, DoT listener reported serving,
// and a fresh heartbeat proving that report is current.
func (ws *WebServer) gatewayDotReady(g *database.Gateway, now int64) bool {
	if g == nil || ws.gatewayDotHostname(g) == "" {
		return false
	}
	if !gatewayHeartbeatFresh(g, now) {
		return false
	}
	return g.Enabled && gatewayDoTOnStandardPort(g) && boolOrDefault(g.DoTEnabled, true) && g.TransportsAvail && g.DoTRunning && g.DoTProbeOK && probeFreshAt(g.ProbeCheckedAt, now) && g.ExternalDoTProbeOK && externalProbeFresh(g, now) && g.CertNotAfter > now
}

func (ws *WebServer) gatewayDotCertStatus(g *database.Gateway, now int64) string {
	if g == nil || ws.gatewayDotHostname(g) == "" {
		return service.CertStatusMissing
	}
	switch {
	case g.CertNotAfter > 0 && g.CertNotAfter <= now:
		return service.CertStatusExpired
	case !g.TransportsAvail || g.CertNotAfter <= now:
		return service.CertStatusMissing
	case !gatewayHeartbeatFresh(g, now) || !g.DoTRunning:
		return service.CertStatusListenerDown
	default:
		return service.CertStatusValid
	}
}

// gatewayNodeIP is the proven address of this gateway for the
// A-record guide: configured ServerIP, else heartbeat-reported IP.
func gatewayNodeIP(g *database.Gateway) string {
	if g == nil {
		return ""
	}
	if ip := usableNodeIP(g.ServerIP); ip != "" {
		return ip
	}
	return usableNodeIP(g.LastReportedIP)
}

// dotGuideText is the actionable Persian guide shown in the
// reseller panel: the exact A record to create, then issuance and
// activation happen on the node from this panel — no direct node
// server access needed. On a shared multi-panel gateway it names
// the shared hostname instead of a dead end.
func (ws *WebServer) dotGuideText(g *database.Gateway, now int64) string {
	host := ws.gatewayDotHostname(g)
	ip := gatewayNodeIP(g)
	// The plain UDP/TCP 53 path is the main subscriber path:
	// its honest external verdict rides every guide, beside
	// (never replaced by) the Private DNS verdict.
	_, _, plainStatus := plainDNSVerdict(g, now)
	plainLine := ""
	if plainStatus != "" {
		plainLine = " " + plainStatus
	}
	if host == "" {
		return "برای Private DNS یک hostname جدا از دامنهٔ اشتراک انتخاب کنید (مثلاً dot.example.com)، برای آن رکورد A به IP همین نود بسازید و بعد همین‌جا ثبتش کنید؛ صدور و تمدید گواهی و فعال‌سازی DoT روی خود نود انجام می‌شود و به دسترسی مستقیم به سرور نود نیاز نیست." + plainLine
	}
	if ws.gatewayDotReady(g, now) {
		guide := fmt.Sprintf("Private DNS آماده است: hostname مشترک این نود «%s» است و مشتری‌ها همین نام را در تنظیمات Private DNS وارد می‌کنند.", host)
		if _, warning := gatewayExternalVerification(g, true); warning != "" {
			// Round 29: ready on an inconclusive external
			// check must say it is not verified from outside.
			guide += " " + warning
		}
		return guide + plainLine
	}
	record := "رکورد A آن را به IP همین نود اشاره دهید"
	if ip != "" {
		record = fmt.Sprintf("رکورد A با نام «%s» و مقدار «%s» بسازید", host, ip)
	}
	shared := ""
	if g.TransportShared {
		shared = " این نود به چند پنل وصل است و hostname و گواهی DoT بین همهٔ پنل‌ها مشترک است؛ همین نام در همهٔ پنل‌ها معتبر است و تغییرش فقط از پنل مالک انجام می‌شود."
	}
	guide := fmt.Sprintf("برای فعال‌شدن Private DNS با hostname «%s» %s و صبر کنید رکورد منتشر شود؛ بعد صدور گواهی روی خود نود انجام و DoT خودکار فعال می‌شود.%s", host, record, shared)
	if _, warning := gatewayExternalVerification(g, false); warning != "" {
		guide += " " + warning
	}
	return guide + plainLine
}

// validateDoTHostname checks a proposed DoT hostname for one
// gateway BEFORE any mutation (round 20). It returns the
// normalised hostname ("" = clear request). Every rejection is a
// clear Persian message and leaves all state untouched.
func (ws *WebServer) validateDoTHostname(g *database.Gateway, raw string) (string, error) {
	if g == nil {
		return "", fmt.Errorf("سرور نود پیدا نشد")
	}
	reported, _ := normalizeResellerSubDomain(g.TransportHostname)
	host, err := normalizeResellerSubDomain(raw)
	if err != nil {
		return "", fmt.Errorf("hostname مخصوص Private DNS معتبر نیست؛ یک نام کامل و جدا از دامنهٔ اشتراک وارد کنید (مثلاً dot.example.com). چیزی تغییر نکرد")
	}
	if host == "" {
		if reported != "" {
			return "", fmt.Errorf("hostname مشترک این درگاه «%s» است و از این پنل پاک نمی‌شود؛ برای ادامهٔ DoT همان hostname را در این پنل ثبت کنید، یا تغییر و حذف آن را از پنل مالک انجام دهید. چیزی تغییر نکرد", reported)
		}
		return "", nil
	}
	if isMasterDomainHost(ws.masterDomains(), host) {
		return "", fmt.Errorf("این hostname متعلق به پنل اصلی است و برای Private DNS نود شما قابل استفاده نیست؛ یک hostname جدا روی دامنهٔ خودتان انتخاب کنید (مثلاً dot.example.com). چیزی تغییر نکرد")
	}
	if ws.db != nil {
		resellers, err := ws.db.ListResellers()
		if err != nil {
			return "", internalOpErr(err)
		}
		for i := range resellers {
			sub, _ := normalizeResellerSubDomain(resellers[i].SubDomain)
			if sub == "" || sub != host {
				continue
			}
			if resellers[i].ID == g.OwnerResellerID {
				return "", fmt.Errorf("این نام همان دامنهٔ اشتراک شماست و برای Private DNS قابل استفاده نیست؛ دامنهٔ اشتراک برای پنل و لینک اشتراک است، ولی hostname مخصوص DoT باید نام جداگانه‌ای باشد که رکورد A آن به IP همین نود اشاره می‌کند (مثلاً dot.example.com). چیزی تغییر نکرد")
			}
			return "", fmt.Errorf("این hostname قبلاً در جای دیگری استفاده شده است؛ یک hostname جدا انتخاب کنید (مثلاً dot.example.com). چیزی تغییر نکرد")
		}
		gateways, err := ws.db.ListGateways()
		if err != nil {
			return "", internalOpErr(err)
		}
		for i := range gateways {
			other := &gateways[i]
			if other.ID == g.ID {
				continue
			}
			otherHost, _ := normalizeResellerSubDomain(other.ACMEDomain)
			if otherHost == "" {
				otherHost, _ = normalizeResellerSubDomain(other.TransportHostname)
			}
			if otherHost == host {
				return "", fmt.Errorf("این hostname قبلاً برای نود دیگری ثبت شده است؛ برای هر نود یک hostname جدا با رکورد A به IP همان نود انتخاب کنید. چیزی تغییر نکرد")
			}
		}
	}
	if reported != "" && host != reported {
		return "", fmt.Errorf("hostname مشترک این درگاه «%s» است و فقط از پنل مالک آن تغییر می‌کند؛ در این پنل همان hostname را ثبت کنید تا DoT با همان نام برای مشتری‌های این پنل هم فعال شود، یا تغییر hostname را از پنل مالک انجام دهید. چیزی تغییر نکرد و DoT فعلی همچنان فعال است", reported)
	}
	return host, nil
}

// validateACMEEmail is a light shape check: empty is allowed
// (the node registers without a contact), a present address must
// look like one before it is stored/sent to the CA.
func validateACMEEmail(raw string) (string, error) {
	email := strings.TrimSpace(raw)
	if email == "" {
		return "", nil
	}
	if len(email) > 254 || strings.ContainsAny(email, " \t\r\n<>\"") {
		return "", fmt.Errorf("ایمیل صدور گواهی معتبر نیست؛ ایمیل را اصلاح کنید یا خالی بگذارید. چیزی تغییر نکرد")
	}
	local, domain, ok := strings.Cut(email, "@")
	if !ok || local == "" || strings.Contains(domain, "@") {
		return "", fmt.Errorf("ایمیل صدور گواهی معتبر نیست؛ ایمیل را اصلاح کنید یا خالی بگذارید. چیزی تغییر نکرد")
	}
	if host, err := normalizeResellerSubDomain(domain); err != nil || host == "" {
		return "", fmt.Errorf("ایمیل صدور گواهی معتبر نیست؛ ایمیل را اصلاح کنید یا خالی بگذارید. چیزی تغییر نکرد")
	}
	return email, nil
}

// rawResellerSubDomain is the stored subscription subdomain
// without validation: the legacy-mix check must compare against
// it even when validateResellerSubDomain now rejects the stored
// value for colliding with the DoT hostname.
func (ws *WebServer) rawResellerSubDomain(client *database.Client) string {
	if client == nil || client.OwnerResellerID == "" || ws.db == nil {
		return ""
	}
	reseller, err := ws.db.GetReseller(client.OwnerResellerID)
	if err != nil || reseller == nil {
		return ""
	}
	host, err := normalizeResellerSubDomain(reseller.SubDomain)
	if err != nil {
		return ""
	}
	return host
}
