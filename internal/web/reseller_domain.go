package web

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
)

// Round 34 host parity: reseller self-service password change,
// own subscription logo validation, real custom-domain ownership
// verification (TXT + DNS + TLS), and the separate reseller login
// domain. Everything here is scoped to the session's reseller; a
// reseller id from a request body is never trusted.

// --- password ----------------------------------------------------

// handleResellerPassword changes the signed-in reseller's own
// password. The current password is required (a stolen session
// must not lock the owner out), the new one passes the same
// strength rule account creation uses, and every OTHER session of
// this reseller is revoked while the current one stays.
func (ws *WebServer) handleResellerPassword(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var in struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	if err := crypto.ValidatePasswordStrength(reseller.Username, in.NewPassword); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Round 82: the current-password guess rides the shared
	// reauth tracker (same budget as every other reauth surface),
	// keyed by client IP + this reseller, checked BEFORE the KDF
	// runs. Without it a stolen reseller session could guess the
	// current password without limit and lock the owner out.
	reauthKey := "reseller:" + reseller.ID
	if ws.reauthBlocked(w, r, reauthKey) {
		return
	}
	release, acquired := ws.acquireKDF(r.Context())
	if !acquired {
		httpx.WriteJSONError(w, http.StatusServiceUnavailable, "Too many authentication attempts; try again shortly")
		return
	}
	ok := crypto.VerifyPassword(reseller.PasswordHash, in.CurrentPassword)
	release()
	if !ok {
		ws.recordReauthFailure(r, reauthKey, in.CurrentPassword)
		httpx.WriteJSONError(w, http.StatusForbidden, "رمز فعلی درست نیست")
		return
	}
	ws.recordReauthSuccess(r, reauthKey)
	if in.NewPassword == in.CurrentPassword {
		httpx.WriteJSONError(w, http.StatusBadRequest, "رمز جدید نباید همان رمز فعلی باشد")
		return
	}
	hash, err := crypto.HashPassword(in.NewPassword)
	if err != nil {
		httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
		return
	}
	if err := ws.db.MutateReseller(reseller.ID, func(fresh *database.Reseller) error {
		fresh.PasswordHash = hash
		fresh.UpdatedAt = time.Now().Unix()
		return nil
	}); err != nil {
		httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
		return
	}
	if ws.sessions != nil {
		ws.sessions.DeleteForUserExcept("reseller:"+reseller.ID,
			presentedSessionToken(r))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- logo --------------------------------------------------------

// validateImageDataURL validates a PNG/JPEG/WebP data URL by
// declared type, strict base64, byte cap and magic/decode (the
// host panel's validate_logo_data, tightened with the server's
// real image decode). It returns the canonical data URL.
func validateImageDataURL(raw string, maxBytes int) (string, error) {
	raw = strings.TrimSpace(raw)
	rest, ok := strings.CutPrefix(raw, "data:image/")
	if !ok {
		return "", fmt.Errorf("تصویر باید PNG یا JPG یا WebP باشد")
	}
	kind, b64, ok := strings.Cut(rest, ";base64,")
	if !ok || (kind != "png" && kind != "jpeg" && kind != "webp") {
		return "", fmt.Errorf("تصویر باید PNG یا JPG یا WebP باشد")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", fmt.Errorf("دادهٔ تصویر معتبر نیست")
	}
	if len(data) > maxBytes {
		return "", fmt.Errorf("حجم تصویر بیشتر از %d کیلوبایت است", maxBytes/1024)
	}
	detected, err := validateLogoImageMax(data, maxBytes)
	if err != nil {
		return "", err
	}
	if detected != "image/"+kind {
		return "", fmt.Errorf("محتوای تصویر با نوع اعلام‌شده نمی‌خواند")
	}
	return "data:image/" + kind + ";base64," +
		base64.StdEncoding.EncodeToString(data), nil
}

const maxResellerLogoBytes = 200 << 10

// --- custom domain claim -----------------------------------------

const (
	subDomainNone     = "none"
	subDomainPending  = "pending"
	subDomainVerified = "verified"
	subDomainFailed   = "failed"
	// subDomainClaimTTL releases an unverified claim (host: 7d).
	subDomainClaimTTL = 7 * 24 * 3600
)

// subDomainUsable reports whether subscription links may use the
// reseller's custom domain: verified, or a legacy domain stored
// before verification existed (status ""). A pending/failed claim
// never reaches a buyer link.
func subDomainUsable(reseller *database.Reseller) bool {
	if reseller == nil || reseller.SubDomain == "" {
		return false
	}
	return reseller.SubDomainStatus == "" ||
		reseller.SubDomainStatus == subDomainVerified
}

// subDomainClaimExpired: an unverified claim older than the TTL
// no longer reserves the name.
func subDomainClaimExpired(reseller *database.Reseller, now int64) bool {
	if reseller == nil || reseller.SubDomain == "" ||
		reseller.SubDomainStatus == subDomainVerified ||
		reseller.SubDomainStatus == "" {
		return false
	}
	claimed := reseller.SubDomainClaimedAt
	if claimed == 0 {
		claimed = reseller.SubDomainCheckedAt
	}
	return claimed > 0 && now-claimed > subDomainClaimTTL
}

// applySubDomainClaim stamps a domain change on the record being
// saved: a new name starts a fresh pending claim with a new TXT
// token; clearing removes the claim; re-saving the same name
// keeps its state (an expired unverified claim restarts).
func applySubDomainClaim(reseller *database.Reseller, host string, now int64) {
	if host == "" {
		reseller.SubDomain = ""
		reseller.SubDomainStatus = subDomainNone
		reseller.SubDomainToken = ""
		reseller.SubDomainClaimedAt = 0
		reseller.SubDomainCheckedAt = 0
		reseller.SubDomainDetail = nil
		return
	}
	if host == reseller.SubDomain && reseller.SubDomainStatus != "" &&
		!subDomainClaimExpired(reseller, now) {
		return
	}
	reseller.SubDomain = host
	reseller.SubDomainStatus = subDomainPending
	reseller.SubDomainToken = "rmd-verify-" + sbRandomHex(16)
	reseller.SubDomainClaimedAt = now
	reseller.SubDomainCheckedAt = 0
	reseller.SubDomainDetail = nil
}

// releaseExpiredSubDomainClaims frees expired unverified claims
// so another reseller may take the name. Called before a claim
// validation; best effort per row.
func (ws *WebServer) releaseExpiredSubDomainClaims(now int64) {
	if ws.db == nil {
		return
	}
	list, err := ws.db.ListResellers()
	if err != nil {
		return
	}
	for i := range list {
		if !subDomainClaimExpired(&list[i], now) {
			continue
		}
		_ = ws.db.MutateReseller(list[i].ID, func(fresh *database.Reseller) error {
			if subDomainClaimExpired(fresh, now) {
				applySubDomainClaim(fresh, "", now)
				fresh.UpdatedAt = now
			}
			return nil
		})
	}
}

// --- verification probes -----------------------------------------
//
// SSRF boundary (host parity): the name is a validated hostname,
// DNS answers come from one fixed DoH endpoint, and the TLS probe
// dials a resolved PUBLIC address with SNI = the domain, so DNS
// rebinding cannot redirect it inside. Tests inject the three
// seams on WebServer.

func (ws *WebServer) dohRecords(ctx context.Context, name, rtype string) ([]string, error) {
	if ws.domainRecordResolver != nil {
		return ws.domainRecordResolver(name, rtype)
	}
	u := "https://cloudflare-dns.com/dns-query?name=" +
		url.QueryEscape(name) + "&type=" + url.QueryEscape(rtype)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/dns-json")
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var payload struct {
		Answer []struct {
			Data string `json:"data"`
		} `json:"Answer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&payload); err != nil {
		return nil, err
	}
	out := []string{}
	for _, a := range payload.Answer {
		v := strings.TrimSpace(a.Data)
		if rtype != "TXT" {
			v = strings.ToLower(strings.TrimSuffix(v, "."))
		}
		out = append(out, v)
	}
	return out, nil
}

func (ws *WebServer) checkDomainTXT(ctx context.Context, domain, token string) bool {
	if len(token) < 16 {
		return false
	}
	records, err := ws.dohRecords(ctx, "_rmd-verify."+domain, "TXT")
	if err != nil {
		return false
	}
	for _, rec := range records {
		if strings.Trim(strings.TrimSpace(rec), `"`) == token {
			return true
		}
	}
	return false
}

// checkDomainDNS: the domain points at this panel — CNAME to the
// panel domain, or a public A record shared with the panel domain
// / equal to the panel public IP. Private answers never count.
func (ws *WebServer) checkDomainDNS(ctx context.Context, domain string) (bool, string) {
	target := ws.effectivePanelDomain()
	if cnames, err := ws.dohRecords(ctx, domain, "CNAME"); err == nil && target != "" {
		for _, c := range cnames {
			if c == target {
				return true, "cname"
			}
		}
	}
	publicA := func(name string) map[string]bool {
		out := map[string]bool{}
		records, err := ws.dohRecords(ctx, name, "A")
		if err != nil {
			return out
		}
		for _, rec := range records {
			if ip := net.ParseIP(rec); ip != nil && ip.IsGlobalUnicast() &&
				!ip.IsPrivate() {
				out[rec] = true
			}
		}
		return out
	}
	mine := publicA(domain)
	if len(mine) == 0 {
		return false, "no-public-a"
	}
	if ws.settings != nil {
		if pub := usableNodeIP(ws.settings.GetPublicIP()); pub != "" && mine[pub] {
			return true, "a-match"
		}
	}
	if target != "" {
		for ip := range publicA(target) {
			if mine[ip] {
				return true, "a-match"
			}
		}
	}
	return false, "a-mismatch"
}

// checkDomainTLS: a valid certificate for the domain answers on
// 443 at a resolved public address (SNI = domain).
func (ws *WebServer) checkDomainTLS(ctx context.Context, domain string) bool {
	if ws.domainTLSChecker != nil {
		return ws.domainTLSChecker(domain)
	}
	records, err := ws.dohRecords(ctx, domain, "A")
	if err != nil {
		return false
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	for _, rec := range records {
		ip := net.ParseIP(rec)
		if ip == nil || !ip.IsGlobalUnicast() || ip.IsPrivate() {
			continue
		}
		conn, err := tls.DialWithDialer(dialer, "tcp",
			net.JoinHostPort(rec, "443"),
			&tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12})
		if err != nil {
			continue
		}
		_ = conn.Close()
		return true
	}
	return false
}

// handleResellerDomainCheck runs the real TXT + DNS + TLS
// verification for the signed-in reseller's claimed domain. All
// three must pass for verified; when TXT+DNS pass but TLS does
// not and the embedded ACME client is wired, issuance for the
// domain starts (the next check then sees the certificate).
// Checks are rate-limited per reseller.
func (ws *WebServer) handleResellerDomainCheck(w http.ResponseWriter, r *http.Request, reseller *database.Reseller) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	now := time.Now().Unix()
	if reseller.SubDomain == "" {
		httpx.WriteJSONError(w, http.StatusBadRequest, "دامنه‌ای ثبت نشده است")
		return
	}
	if reseller.SubLocked {
		httpx.WriteJSONError(w, http.StatusForbidden,
			"تم و دامنهٔ این پنل توسط مدیر قفل شده است")
		return
	}
	if !ws.domainCheckAllowed(reseller.ID, now) {
		httpx.WriteJSONError(w, http.StatusTooManyRequests,
			"بررسی دامنه محدود شده است؛ کمی بعد دوباره تلاش کنید")
		return
	}
	if subDomainClaimExpired(reseller, now) {
		_ = ws.db.MutateReseller(reseller.ID, func(fresh *database.Reseller) error {
			if subDomainClaimExpired(fresh, now) {
				applySubDomainClaim(fresh, "", now)
				fresh.UpdatedAt = now
			}
			return nil
		})
		httpx.WriteJSONError(w, http.StatusGone,
			"مهلت تأیید دامنه تمام و دامنه آزاد شد؛ دوباره ثبتش کنید")
		return
	}
	domain := reseller.SubDomain
	// A legacy domain has no token yet: mint the claim now so the
	// owner can prove ownership; links keep working meanwhile
	// only until this check concludes (status leaves legacy).
	token := reseller.SubDomainToken
	if token == "" {
		token = "rmd-verify-" + sbRandomHex(16)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	txtOK := ws.checkDomainTXT(ctx, domain, token)
	dnsOK, dnsHint := ws.checkDomainDNS(ctx, domain)
	tlsOK := dnsOK && ws.checkDomainTLS(ctx, domain)
	detail := map[string]string{
		"txt": boolWord(txtOK), "dns": dnsHint, "tls": boolWord(tlsOK),
	}
	status := subDomainFailed
	if txtOK && dnsOK && tlsOK {
		status = subDomainVerified
	} else if txtOK && dnsOK {
		status = subDomainPending
		detail["tls"] = "pending"
		// Issue the certificate ourselves when we can: the domain
		// already points here and ownership is proven.
		if _, email := ws.tlsSettings.ACMEContact(); ws.acmeManager != nil {
			if issuing, _ := ws.startACMEIssuance(domain, email,
				acmePurposeResellerDomain); issuing {
				detail["tls"] = "issuing"
			}
		}
	}
	err := ws.db.MutateReseller(reseller.ID, func(fresh *database.Reseller) error {
		if fresh.SubDomain != domain {
			return fmt.Errorf("domain changed during check")
		}
		fresh.SubDomainStatus = status
		fresh.SubDomainToken = token
		if fresh.SubDomainClaimedAt == 0 {
			fresh.SubDomainClaimedAt = now
		}
		fresh.SubDomainCheckedAt = now
		fresh.SubDomainDetail = detail
		fresh.UpdatedAt = now
		return nil
	})
	if err != nil {
		httpx.WriteJSONError(w, http.StatusConflict, err.Error())
		return
	}
	if status == subDomainVerified {
		ws.loadExtraDomainCerts()
	}
	fresh, _ := ws.db.GetReseller(reseller.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "domain": domain, "status": status,
		"txt": txtOK, "dns": dnsOK, "tls": tlsOK, "detail": detail,
		"reseller": ws.viewReseller(fresh, now),
	})
}

func boolWord(ok bool) string {
	if ok {
		return "ok"
	}
	return "failed"
}

// domainCheckAllowed: at most 10 checks per reseller per hour
// (host parity), in-memory.
func (ws *WebServer) domainCheckAllowed(resellerID string, now int64) bool {
	ws.domainCheckMu.Lock()
	defer ws.domainCheckMu.Unlock()
	if ws.domainChecks == nil {
		ws.domainChecks = map[string][]int64{}
	}
	recent := ws.domainChecks[resellerID][:0]
	for _, at := range ws.domainChecks[resellerID] {
		if now-at < 3600 {
			recent = append(recent, at)
		}
	}
	if len(recent) >= 10 {
		ws.domainChecks[resellerID] = recent
		return false
	}
	ws.domainChecks[resellerID] = append(recent, now)
	return true
}

// --- reseller login domain ---------------------------------------

const resellerDomainSettingKey = "reseller_domain"

// resellerLoginDomain is the admin-configured separate login
// hostname for resellers ("" = the panel origin, as before).
func (ws *WebServer) resellerLoginDomain() string {
	if ws.db == nil {
		return ""
	}
	var domain string
	if err := ws.db.GetSetting(resellerDomainSettingKey, &domain); err != nil {
		return ""
	}
	host, err := normalizeResellerSubDomain(domain)
	if err != nil {
		return ""
	}
	return host
}

// resellerLoginURL is the address delivery cards and the admin
// panel hand resellers: the login domain when configured, else
// the given origin.
func (ws *WebServer) resellerLoginURL(origin string) string {
	if domain := ws.resellerLoginDomain(); domain != "" {
		return "https://" + domain + "/reseller/login"
	}
	return strings.TrimSuffix(origin, "/") + "/reseller/login"
}

// handleResellerDomainSetting: admin GET/POST of the login
// domain. It must not collide with the panel/subscription/DoT
// names or any reseller's custom domain.
func (ws *WebServer) handleResellerDomainSetting(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		writeJSON(w, http.StatusOK, map[string]any{
			"reseller_domain": ws.resellerLoginDomain(),
			"login_url":       ws.resellerLoginURL(""),
		})
	case http.MethodPost, http.MethodPut:
		var in struct {
			ResellerDomain string `json:"reseller_domain"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		host, err := normalizeResellerSubDomain(in.ResellerDomain)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if host != "" {
			if isMasterDomainHost(ws.masterDomains(), host) {
				httpx.WriteJSONError(w, http.StatusBadRequest,
					"این دامنه متعلق به پنل اصلی است و قابل استفاده نیست")
				return
			}
			if ws.db != nil {
				if list, err := ws.db.ListResellers(); err == nil {
					for i := range list {
						if other, _ := normalizeResellerSubDomain(list[i].SubDomain); other == host {
							httpx.WriteJSONError(w, http.StatusBadRequest,
								"این دامنه دامنهٔ اشتراک یک نماینده است")
							return
						}
					}
				}
				if gateways, err := ws.db.ListGateways(); err == nil {
					for i := range gateways {
						for _, raw := range []string{gateways[i].ACMEDomain, gateways[i].TransportHostname} {
							if dot, _ := normalizeResellerSubDomain(raw); dot != "" && dot == host {
								httpx.WriteJSONError(w, http.StatusBadRequest,
									"این نام hostname مخصوص Private DNS یک نود است")
								return
							}
						}
					}
				}
			}
		}
		if ws.db == nil {
			httpx.WriteJSONError(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		if err := ws.db.SetSetting(resellerDomainSettingKey, host); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		detail := ""
		if host != "" && ws.acmeManager != nil {
			_, email := ws.tlsSettings.ACMEContact()
			if issuing, d := ws.startACMEIssuance(host, email,
				acmePurposeResellerDomain); issuing {
				detail = d
			}
		}
		ws.loadExtraDomainCerts()
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "reseller_domain": host,
			"login_url": ws.resellerLoginURL(""), "detail": detail,
		})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT")
	}
}

// customDomainOwner resolves a Host to the reseller whose usable
// custom domain it is ("" = none), cached briefly like the
// landing brand map.
func (ws *WebServer) customDomainOwner(host string) string {
	now := time.Now().Unix()
	ws.customDomainMu.Lock()
	defer ws.customDomainMu.Unlock()
	if ws.customDomainCache == nil || now-ws.customDomainAt > 15 {
		cache := map[string]string{}
		if ws.db != nil {
			if list, err := ws.db.ListResellers(); err == nil {
				claims := map[string]int{}
				for i := range list {
					if h, err := normalizeResellerSubDomain(list[i].SubDomain); err == nil && h != "" {
						claims[h]++
					}
				}
				for i := range list {
					r := &list[i]
					if !r.Enabled || !subDomainUsable(r) {
						continue
					}
					if h, err := normalizeResellerSubDomain(r.SubDomain); err == nil &&
						h != "" && claims[h] == 1 {
						cache[h] = r.ID
					}
				}
			}
		}
		ws.customDomainCache = cache
		ws.customDomainAt = now
	}
	return ws.customDomainCache[host]
}

func isResellerPortalPath(p string) bool {
	return p == "/resellers" || p == "/reseller" ||
		p == "/reseller/login" || strings.HasPrefix(p, "/reseller/api/")
}

// hostGuard enforces the login/custom-domain separation. It
// reports whether the request was fully answered here.
func (ws *WebServer) hostGuard(w http.ResponseWriter, r *http.Request, inner http.Handler, p string) bool {
	host := landingHostKey(r.Host)
	if host == "" {
		return false
	}
	loginDomain := ws.resellerLoginDomain()
	if loginDomain != "" && host == loginDomain {
		if p == "/" {
			http.Redirect(w, r, "/reseller/login", http.StatusFound)
			return true
		}
		if ws.serveResellerPortal(w, r, inner, p) {
			return true
		}
		http.NotFound(w, r)
		return true
	}
	if loginDomain != "" && isResellerPortalPath(p) {
		// The reseller surface lives on its own domain now; the
		// panel domain (and every other name except a bare IP
		// fallback) refuses it. IP access stays as the operator
		// fallback when DNS/TLS for the login domain is broken.
		if net.ParseIP(host) == nil {
			http.NotFound(w, r)
			return true
		}
		return false
	}
	if owner := ws.customDomainOwner(host); owner != "" {
		// A reseller's verified domain serves only their
		// subscription surface: root landing (their brand),
		// portal pages and portal assets. No admin, no reseller
		// login, no master logo/brand assets.
		switch {
		case p == "/":
			ws.serveLandingPage(w, r)
		case strings.HasPrefix(p, "/sub/") || strings.HasPrefix(p, "/ip/") ||
			strings.HasPrefix(p, "/api/sub/"):
			inner.ServeHTTP(w, r)
		case p == "/css/portal.css" || p == "/js/portal.js" ||
			strings.HasPrefix(p, "/fonts/"):
			ws.staticHandler().ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
		return true
	}
	return false
}
