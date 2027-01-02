// Subscriber portal: the two public, token-authenticated routes a reseller's
// customer actually visits (/sub/<token>, /ip/<token>) plus the JSON endpoint the
// page's sync button calls (/api/sub/<token>).
//
// The token in the path is the credential. Nothing here is behind requireAuth,
// so every value that reaches the page is treated as untrusted.
package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"strings"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/service"
	"whiteprivatedns/internal/version"
)

// portalRetryAfterSeconds is the Retry-After value for a rate-limited
// portal caller: the failure window, after which the oldest failures
// have certainly aged out.
func portalRetryAfterSeconds() string {
	return fmt.Sprintf("%d", int(service.PortalFailureWindow/time.Second))
}

// writePortalRateLimited answers a blocked portal JSON caller. It says
// nothing about whether the token or secret was right.
func writePortalRateLimited(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", portalRetryAfterSeconds())
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false,
		"error":   "Too many failed attempts. Try again later.",
		"reason":  "rate_limited",
	})
}

// handleSubDataAPI serves the subscriber portal's read-only JSON, keyed by the
// token in the path (v2.1.0 Phase B / Mantis C-03: this endpoint no longer
// registers anything — the write moved to the secret-gated POST /ip/<token>).
// Unauthenticated by design: the token is the portal's read credential, and
// everything it returns is display data.
// portalEnabled reports whether the subscription portal surface is
// on. Disabling it must close the routes on EVERY listener (panel,
// DoH, dedicated), not just retire the dedicated socket.
func (ws *WebServer) portalEnabled() bool {
	return ws.subSettings == nil || ws.subSettings.IsEnabled()
}

// ipRegisterNoPassword is the master opt-in "register IP
// without password" (settings toggle). Every buyer surface —
// this portal, the node portal (via the heartbeat snapshot),
// the mini app, bot delivery/guide — reads the same setting
// through here so turning it on removes the registration
// secret from all of them at once.
func (ws *WebServer) ipRegisterNoPassword() bool {
	if ws == nil || ws.db == nil {
		return false
	}
	var v bool
	_ = ws.db.GetSetting("ip_register_no_password", &v)
	return v
}

// deliveryLinkIdentity resolves a dashboard session presented on the
// portal data route. The master panel's copy-card action sends its
// session so the per-client delivery links stay fetchable for an
// expired client or with the public portal switched off (round 9):
// the public route alone dead-ended exactly the reseller-owned
// cards that must never fall back to the master domain. No session
// (or a viewer session, which never gets copy actions) keeps the
// public behaviour untouched.
func (ws *WebServer) deliveryLinkIdentity(r *http.Request) (service.SessionIdentity, bool) {
	if ws.sessions == nil {
		return service.SessionIdentity{}, false
	}
	tok := presentedSessionToken(r)
	if tok == "" {
		return service.SessionIdentity{}, false
	}
	id, ok := ws.sessions.Identity(tok)
	if !ok || id.Role == roleViewer {
		return service.SessionIdentity{}, false
	}
	return id, true
}

// canFetchDeliveryLinks: admin/operator sessions may fetch any
// client's links; a reseller session only its own clients'.
func canFetchDeliveryLinks(id service.SessionIdentity, client *database.Client) bool {
	if client == nil {
		return false
	}
	switch id.Role {
	case roleAdmin, roleOperator, "":
		return true
	case roleReseller:
		return client.OwnerResellerID != "" &&
			strings.TrimPrefix(id.Username, "reseller:") == client.OwnerResellerID
	}
	return false
}

// portalHostMismatch reports whether the request arrived on
// a reseller's dedicated domain but the token belongs to
// someone else (the master or another reseller). Round 80:
// that domain serves only its owner's customers -- a foreign
// token gets the same neutral 404 as an invalid one, so the
// master brand and master subscription link never render on
// a reseller domain. Non-custom hosts never mismatch.
func (ws *WebServer) portalHostMismatch(r *http.Request, client *database.Client) bool {
	if client == nil {
		return false
	}
	owner := ws.customDomainOwner(landingHostKey(r.Host))
	return owner != "" && client.OwnerResellerID != owner
}

func (ws *WebServer) handleSubDataAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/api/sub/")
	token = strings.TrimSpace(strings.TrimSuffix(token, "/"))
	token = strings.TrimSuffix(token, "/sync")

	// Failure-based rate limit: unknown-token guesses spend budget,
	// successful reads never do (see service.PortalAttemptTracker).
	// A dashboard session fetching delivery links is authenticated
	// already and skips the public budget entirely.
	identity, linkCaller := ws.deliveryLinkIdentity(r)
	clientIP := netutil.ClientIP(r)
	if !linkCaller && ws.portalAttempts().Blocked(clientIP, token, service.PortalScopeRead) {
		writePortalRateLimited(w)
		return
	}
	client, err := ws.clients.LookupByToken(token)
	if ws.portalHostMismatch(r, client) {
		// Foreign token on a reseller domain: neutral 404,
		// even for an owner session -- the master link must
		// not leak through this host.
		if !linkCaller {
			ws.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRead)
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"success":false,"error":"Invalid or expired subscription token"}`))
		return
	}
	ownerFetch := linkCaller && canFetchDeliveryLinks(identity, client)
	// The public portal switch closes this route for everyone
	// except an owner session fetching delivery links; likewise an
	// expired client stays a public 404 but its owner can still
	// copy the card (to renew/deliver) without any master-domain
	// fallback in the frontend.
	if !ws.portalEnabled() && !ownerFetch {
		http.NotFound(w, r)
		return
	}
	if err != nil && !(ownerFetch && errors.Is(err, database.ErrClientExpired)) {
		if !linkCaller && !errors.Is(err, database.ErrClientExpired) {
			ws.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRead)
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"success":false,"error":"Invalid or expired subscription token"}`))
		return
	}
	if !linkCaller {
		ws.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRead)
	}

	// The portal page stays read-only even for an expired, suspended or
	// quota-drained account; the registration API is where the gates bite.
	// ViewClient folds the pending traffic ledger in, so the quota figures the
	// page renders are the ones the resolver actually enforces.

	// Plain DNS is an IP or nothing (round 18): the request Host
	// (a hostname) and 127.0.0.1 are never handed out as the DNS
	// address. dnsPairForClient below resolves the serving
	// node's address; this is only the master fallback.
	serverDNS := usableNodeIP(ws.settings.GetPublicIP())

	// The one Private DNS contract (private_dns.go): the same
	// hostname/DoH/readiness the HTML page and Guide render.
	// The hostname is present only with a valid certificate and
	// a ready DoT listener; dot_domain is respected and a
	// reseller buyer never sees a master domain.
	contract := ws.privateDNSForClient(client)
	serverHost := contract.Hostname

	// RegisterIP hands back the record as it is stored, so its counter is only as
	// fresh as the last flush — up to a flush interval behind. Quota enforcement
	// compares against the live total, so reporting the stored one let a subscriber
	// whose traffic had already been cut off read a page that still showed quota
	// left. ViewClient folds the pending bytes in and answers the two questions the
	// page would otherwise have to answer for itself — am I over my limit, and when
	// does the allowance come back — using the daemon's own rule rather than a second
	// copy of it in JavaScript.
	primary, dnsSecondary := ws.dnsPairForClient(client, serverDNS)
	serverDNS = primary
	view := ws.clients.ViewClient(client)

	// The nested client object is the explicit whitelist DTO
	// (portal_dto.go), never the stored record: this endpoint is
	// unauthenticated and reached by anyone holding the portal link,
	// so credentials (token, register_secret — the WRITE credential
	// whose leak would collapse the out-of-band separation the whole
	// Phase B design rests on, Mantis C-03), the operator's note,
	// tenant/node internals and the bound-IP list must not ride out.
	// The ONE exception is the authenticated owner session fetching
	// delivery links for its own client (the panel copy-card): that
	// card must carry the secret next to the link, and the session
	// already proves the seller. A public caller never sees it.
	// No-password mode: even the owner copy-card gets no secret to
	// hand over — there is nothing to enter.
	noPassword := ws.ipRegisterNoPassword()
	includeSecret := ownerFetch && !noPassword
	registerSecret := ""
	if includeSecret {
		registerSecret = view.RegisterSecret
	}

	// Per-client delivery links on the OWNER's domain: a
	// reseller-owned client's card copied from the master panel
	// used to carry the master subscription/DoH domain because
	// the dashboard rebuilt links from /api/config. These are
	// the same owner-domain links the bot delivers; they carry
	// only the token the caller already presented. A reseller
	// with no subscription domain of their own gets EMPTY links,
	// never the master fallback subscriptionLinkForClient would
	// otherwise produce: copying nothing beats leaking the
	// master domain, and the panel says why.
	subscriptionLink := ws.subscriptionLinkForClient(client)
	registerLink := ws.registerLinkForClient(client)
	dohURL := contract.DoHURL
	if client.OwnerResellerID != "" && ws.resellerSubDomain(client) == "" {
		subscriptionLink, registerLink = "", ""
		// dohURL/serverHost already came from the contract,
		// which suppresses every master name for this buyer;
		// an own-node endpoint stays available.
	}

	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":              true,
		"client":               portalClientDTOFrom(view, includeSecret),
		"detected_ip":          clientIP,
		"server_dns":           serverDNS,
		"server_dns_secondary": dnsSecondary,
		"dns_pair_status":      dnsPairStatus(serverDNS, dnsSecondary),
		// server_host is the DoT/DoH name; server_dns stays the plain-DNS address so
		// existing consumers keep working.
		"server_host": serverHost,
		"has_domain":  serverHost != "",
		// Private DNS contract + honest connection test.
		"private_dns_hostname":        contract.Hostname,
		"private_dns_ready":           contract.Ready,
		"private_dns_cert_status":     contract.CertStatus,
		"private_dns_cert_expires_at": contract.CertExpiresAt,
		"dot_ready":                   contract.DoTReady,
		"doh_ready":                   contract.DoHReady,
		"external_verification":       contract.ExternalVerification,
		"private_dns_warning":         contract.Warning,
		"dns_test":                    ws.dnsTestForClientLang(client, clientIP, contract, r.URL.Query().Get("lang")),
		"traffic_used_bytes":          view.TrafficUsedBytes,
		"traffic_limit_gb":            view.TrafficLimitGB,
		"expires_at":                  view.ExpiresAt,

		// Flat copies of the computed figures, so a client of this endpoint does not
		// have to reach into the nested object for them. Absent, not zero, when the
		// account has no cycle.
		"next_traffic_reset": view.NextTrafficReset,
		"quota_exceeded":     view.QuotaExceeded,

		"subscription_link": subscriptionLink,
		// Empty for public callers; the owner session's copy-card
		// reads the secret from here (same value as client.register_secret).
		"register_secret":         registerSecret,
		"ip_register_no_password": noPassword,
		"register_link":           registerLink,
		"doh_url":                 dohURL,
	})
}

// handleSubscriptionPage renders the subscriber portal at GET /sub/<token>.
//
// Phase B (Mantis C-01..C-03): this route no longer writes anything. Opening a
// portal link used to re-bind the subscription's single allowed address to
// whoever fetched it — the write rode on a GET that a chat preview, a prefetch
// or anyone holding the pasted link could fire. The page is now a pure overview
// (identity, live address detection, quota, expiry, endpoints and guides), and
// the one write left in the subscriber's world is the deliberate, secret-gated
// POST to /ip/<token> below.
// portalBrandTitle is the brand line on the subscriber page: the
// customer's own brand name (sales-bot settings) when they set one, else
// the subscription title, which itself falls back to "RMD PANEL".
func (ws *WebServer) portalBrandTitle() string {
	if ws.db != nil {
		if name := strings.TrimSpace(service.LoadSalesBotConfig(ws.db).BrandName); name != "" {
			return name
		}
	}
	return ws.subSettings.GetTitle()
}

func (ws *WebServer) handleSubscriptionPage(w http.ResponseWriter, r *http.Request) {
	if !ws.portalEnabled() {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/sub/")
	token = strings.TrimSpace(strings.TrimSuffix(token, "/"))

	clientIP := netutil.ClientIP(r)
	if ws.portalAttempts().Blocked(clientIP, token, service.PortalScopeRead) {
		w.Header().Set("Retry-After", portalRetryAfterSeconds())
		http.Error(w, "Too many attempts. Try again later. / تلاش‌های ناموفق زیاد است؛ کمی بعد دوباره تلاش کنید.", http.StatusTooManyRequests)
		return
	}
	client, err := ws.clients.LookupByToken(token)
	if ws.portalHostMismatch(r, client) {
		ws.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRead)
		http.NotFound(w, r)
		return
	}
	if err != nil {
		status := portalStatusInvalid
		if errors.Is(err, database.ErrClientExpired) {
			status = portalStatusExpired
		} else {
			ws.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRead)
		}
		// Round 87: pass the expired client through (nil only for
		// an unknown token) so the error page can carry its
		// owner's branding; discarding it rendered the page with
		// no owner context at all.
		ws.renderIPResultPage(w, r, status, clientIP, client, "")
		return
	}
	ws.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRead)

	serverDNS := ws.serverDNSForDisplay(r)
	// The page is an overview: the status line says so, and the register card
	// below is where a binding moves.
	ws.renderIPResultPage(w, r, portalStatusOverview, clientIP, client, serverDNS)
}

// serverDNSForDisplay resolves the master fallback address the
// portal may advertise as plain DNS: the configured public IP
// when it is a usable plain-DNS address, else "". The request
// Host is never used (round 18): a hostname — or 127.0.0.1 when
// the panel is reached locally — typed into a console's DNS box
// resolves nowhere, and a Host header is caller-controlled.
func (ws *WebServer) serverDNSForDisplay(r *http.Request) string {
	return usableNodeIP(ws.settings.GetPublicIP())
}

// handleRegisterIPAPI is the subscriber's one write: POST /ip/<token> with the
// out-of-band register secret binds a new address to the subscription.
//
// Body (JSON): {"secret": "...", "ip": "203.0.113.9" (optional)}. With no "ip"
// the caller's own address is bound — the 1-click flow the portal page drives;
// with one, an explicit address is bound for subscribers whose gaming device
// sits behind a different NAT than the device holding the page.
//
// The gates run in this order, deliberately: token+secret first (a caller that
// fails here gets the same answer whether the token or the secret was wrong),
// then suspension, expiry, quota — each a distinct, actionable failure — then
// address validation, then the bind itself.
//
// Duplicate addresses across two DIFFERENT subscriptions are refused with 409
// and logged, never de-activating either account: shared CGNAT addresses are
// ordinary on Iranian mobile networks, and auto-disabling a paying account over
// one would be the cure killing the patient.
func (ws *WebServer) handleRegisterIPAPI(w http.ResponseWriter, r *http.Request) {
	if !ws.portalEnabled() {
		http.NotFound(w, r)
		return
	}
	// GET/HEAD answers with the explainer page instead of a bare 405: the old
	// GET on this address auto-registered the caller, so old bookmarks and
	// chat unfurls land here and deserve to be told what changed and where
	// their portal now lives — in both languages, with no script.
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		ws.handleIPPage(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/ip/")
	token = strings.TrimSpace(strings.TrimSuffix(token, "/"))

	// Forwarding headers are only believed from a trusted local/private hop:
	// this endpoint binds whatever address it sees to a subscription, so an
	// arbitrary caller must not be able to nominate one via X-Forwarded-For.
	clientIP := netutil.ClientIP(r)
	if ws.portalAttempts().Blocked(clientIP, token, service.PortalScopeRegister) {
		writePortalRateLimited(w)
		return
	}

	var req struct {
		Secret string `json:"secret"`
		IP     string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		httpx.WriteJSONError(w, http.StatusBadRequest, "the request body could not be read as JSON")
		return
	}

	// An empty secret is the caller's own input, answered before any
	// token lookup so it reveals nothing about the token — and with
	// the exact instruction, never the ambiguous generic failure
	// ("check the secret and address") that dead-ended buyers who
	// were never handed a secret.
	ipNoPassword := ws.ipRegisterNoPassword()
	if !ipNoPassword && strings.TrimSpace(req.Secret) == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":  "رمز ثبت را وارد کنید؛ رمز روی کارت تحویل اشتراک کنار لینک است و اگر آن را ندارید از فروشنده بگیرید. / Enter your registration secret; it is on the delivery card next to the link. If you do not have it, ask your seller for it.",
			"reason": "secret_empty",
		})
		return
	}

	bindIP := req.IP
	if strings.TrimSpace(bindIP) == "" {
		bindIP = clientIP
	}

	// Snapshot the bound addresses so the success answer can say
	// plainly whether the new IP replaced an old one (device cap
	// full) — there is no buyer delete-IP path, registration is the
	// only write and it must never dead-end on a full cap.
	var prevIPs []string
	if prev, perr := ws.clients.FindClientByToken(token); perr == nil && prev != nil {
		if ws.portalHostMismatch(r, prev) {
			// Same domain rule as the read surface: a
			// foreign token cannot bind (or learn the
			// master brand) through a reseller domain.
			ws.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRegister)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"success":false,"error":"Invalid or expired subscription token"}`))
			return
		}
		prevIPs = append(prevIPs, prev.AllowedIPs...)
	}
	var client *database.Client
	var alreadyPresent bool
	var err error
	if ipNoPassword {
		// Master opt-in: the token alone authorizes the bind;
		// any secret field sent is ignored, and a legacy record
		// with no secret issued registers too.
		client, alreadyPresent, err = ws.clients.RegisterIPWithoutSecret(token, bindIP)
	} else {
		client, alreadyPresent, err = ws.clients.RegisterIP(token, req.Secret, bindIP)
	}
	if err != nil {
		if errors.Is(err, database.ErrClientNotFound) {
			// Unknown token or wrong secret: the one auth failure.
			ws.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRegister)
		} else if errors.Is(err, service.ErrRegisterSecretNotIssued) {
			// Not a guess and not a success: the secret has just been
			// issued for the seller to hand over. Neither spend nor
			// clear the failure budget.
		} else {
			// Every other refusal happens after the secret checked
			// out, so it proves the credential and clears the bucket.
			ws.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRegister)
		}
		// Each failure carries a machine-readable `reason` beside the human text.
		// The portal is bilingual and cannot ask the server which language the
		// reader chose, so it renders its own translated line from the reason
		// code. Without this the page showed one generic "wrong secret" for
		// every cause — a subscriber whose address was already bound to another
		// subscription, or whose plan had lapsed, was told their secret was
		// wrong and had no idea what to fix.
		status, reason, msg := http.StatusInternalServerError, "internal",
			"خطای داخلی سرور؛ کمی بعد دوباره تلاش کنید. / Internal server error; please try again later."
		switch {
		case errors.Is(err, database.ErrClientNotFound):
			// Token unknown OR secret wrong — one answer for both (C-03).
			status, reason = http.StatusUnauthorized, "secret"
			msg = "Invalid subscription token or registration secret"
			if ipNoPassword {
				reason = "invalid_token"
				msg = "لینک اشتراک معتبر نیست. / Invalid subscription link."
			}
		case errors.Is(err, service.ErrRegisterSecretNotIssued):
			status, reason = http.StatusConflict, "secret_not_issued"
			msg = "برای اشتراک شما رمز ثبت صادر نشده بود و همین حالا صادر شد؛ آن را از فروشنده بگیرید و دوباره تلاش کنید. آی‌پی هنوز ثبت نشده است. / No registration secret had been issued for your subscription; one has just been issued. Ask your seller for it and try again. Your IP is not registered yet."
		case errors.Is(err, database.ErrClientSuspended):
			status, reason = http.StatusForbidden, "suspended"
			msg = "This subscription has been suspended. Contact your provider."
		case errors.Is(err, database.ErrClientExpired):
			status, reason = http.StatusForbidden, "expired"
			msg = "This subscription has expired."
		case errors.Is(err, database.ErrQuotaExceeded):
			status, reason = http.StatusForbidden, "quota"
			msg = "This subscription's traffic allowance is exhausted."
		case errors.Is(err, service.ErrDuplicateIPConflict):
			log.Printf("[Portal] IP %s is already bound to another subscription; bind request refused", bindIP)
			status, reason = http.StatusConflict, "conflict"
			msg = "This IP address is already registered to another subscription. Contact your provider."
		}
		if errors.Is(err, service.ErrInvalidIP) {
			status, reason = http.StatusBadRequest, "invalid"
			msg = "آدرس IP معتبر نیست. / That IP address is not valid."
		}
		if status == http.StatusInternalServerError {
			// Internal detail stays in the server log; the
			// subscriber gets a plain Persian/English line.
			log.Printf("[Portal] register IP internal error: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "reason": reason})
		return
	}

	ws.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRegister)
	// A portal IP registration must reach the external node on
	// its next heartbeat: the heartbeat config cache keys on the
	// gateway config version, so without this bump the node keeps
	// the old allowed-IP list and refuses the subscriber even
	// though the panel shows the IP registered. Bump even when
	// the address was already present — a repeat registration is
	// the buyer's retry after an earlier bump/node delivery
	// failed, and skipping it left that failure permanent. A
	// failed bump is answered as an error, never a false success.
	if bumpFailed(w, ws.bumpNodeGatewayErr(client.NodeID)) {
		return
	}
	replacedIPs := []string{}
	for _, old := range prevIPs {
		kept := false
		for _, cur := range client.AllowedIPs {
			if cur == old {
				kept = true
				break
			}
		}
		if !kept {
			replacedIPs = append(replacedIPs, old)
		}
	}
	fa, en := portalBundle(portalLangFa), portalBundle(portalLangEn)
	msgFa, msgEn := fa.MsgRegisterOK, en.MsgRegisterOK
	if len(replacedIPs) > 0 {
		msgFa, msgEn = fa.MsgRegisterReplaced, en.MsgRegisterReplaced
	} else if alreadyPresent {
		msgFa, msgEn = fa.MsgRegisterAlready, en.MsgRegisterAlready
	}
	dnsPrimary, dnsSecondary := ws.dnsPairForClient(client, ws.serverDNSForDisplay(r))
	view := ws.clients.ViewClient(client)
	// Same whitelist DTO as the read API (portal_dto.go): the
	// operator's private note, the write secret and every other
	// internal field never ride back to the subscriber.
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":              true,
		"already_bound":        alreadyPresent,
		"ip_replaced":          len(replacedIPs) > 0,
		"message_fa":           msgFa,
		"message_en":           msgEn,
		"bound_ip":             normalizeIPString(bindIP),
		"detected_ip":          normalizeIPString(clientIP),
		"server_dns":           dnsPrimary,
		"server_dns_secondary": dnsSecondary,
		"dns_pair_status":      dnsPairStatus(dnsPrimary, dnsSecondary),
		"client":               portalClientDTOFrom(view, false),
		"traffic_used_bytes":   view.TrafficUsedBytes,
		"traffic_limit_gb":     view.TrafficLimitGB,
		"quota_exceeded":       view.QuotaExceeded,
	})
}

// normalizeIPString renders an IP in canonical form so the
// portal's "this device is registered" comparison matches the
// stored form (round 24: expanded IPv6 never matched).
func normalizeIPString(v string) string {
	if ip := net.ParseIP(strings.TrimSpace(v)); ip != nil {
		return ip.String()
	}
	return v
}

// handleIPPage explains the API to a subscriber (or an old bookmark) that
// opened /ip/<token> with GET. The verb that used to auto-register is gone on
// purpose (C-03); this page says what the address is for and where the portal
// lives, in both languages, with no script.
func (ws *WebServer) handleIPPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	// Neutral portal brand only: this URL is handed to a reseller's
	// buyer, so the master brand/logo must never appear here. The
	// language follows the same negotiation as the portal itself.
	lang := negotiatePortalLang(w, r, ws.loadPanelBrand().Language)
	t := portalBundle(lang)
	// Round 72: neutral title only. Reading ambient
	// ws.salesScope here raced scoped sales passes and
	// could leak another tenant brand to a public page.
	title := t.NeutralTitle
	dir := portalDir(lang)
	head, body := "IP registration API", "POST your new address here with your registration secret.<br>Open your <b>/sub/…</b> portal link to manage your IP."
	if ws.ipRegisterNoPassword() {
		body = "Open your <b>/sub/…</b> portal link and press “Register my IP” to manage your IP."
	}
	if lang == portalLangFa {
		head = "ثبت آی‌پی"
		body = "این آدرس API ثبت آی‌پی است و با «رمز ثبت» کار می‌کند.<br>برای مدیریت آی‌پی، لینک پورتال <b>/sub/…</b> خود را باز کنید."
		if ws.ipRegisterNoPassword() {
			body = "لینک پورتال <b>/sub/…</b> خود را باز کنید و دکمهٔ «ثبت آی‌پی من» را بزنید."
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page := "<!DOCTYPE html>\n<html lang=\"" + lang + "\" dir=\"" + dir + "\">\n<head>\n" +
		"  <meta charset=\"UTF-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n" +
		"  <meta name=\"robots\" content=\"noindex, nofollow\">\n" +
		"  <title>" + template.HTMLEscapeString(title) + " — " + head + "</title>\n" +
		"  <link rel=\"stylesheet\" href=\"/css/portal.css\">\n</head>\n" +
		"<body class=\"portal center\">\n  <div class=\"wrap wrap-narrow\">\n    <div class=\"card error-card\">\n" +
		"      <div class=\"error-mark\" aria-hidden=\"true\"><i class=\"ico ico-info\"></i></div>\n" +
		"      <div>\n        <h1 class=\"title\">" + head + "</h1>\n" +
		"        <p class=\"subtitle\">" + template.HTMLEscapeString(title) + "</p>\n      </div>\n" +
		"      <div class=\"error-box\">\n        <div class=\"value-lg\" style=\"font-size:.9rem\">" + body + "</div>\n      </div>\n" +
		"      <div class=\"footer\">" + template.HTMLEscapeString(title) + "</div>\n    </div>\n  </div>\n</body>\n</html>"
	_, _ = w.Write([]byte(page))
}

// trafficCycleLabel names a quota cycle in the language the page is being rendered in.
// The second result is false for an account with no cycle and for a stored value this
// build does not recognise — an older record written by a newer binary, say — so an
// unknown name renders no row rather than a row promising a renewal on a date nothing
// will honour.
func trafficCycleLabel(cycle string, t portalText) (string, bool) {
	switch cycle {
	case service.TrafficCycleDaily:
		return t.CycleDaily, true
	case service.TrafficCycleWeekly:
		return t.CycleWeekly, true
	case service.TrafficCycleMonthly:
		return t.CycleMonthly, true
	}
	return "", false
}

// safeHostDisplay keeps only the characters a hostname or IP literal can legally
// contain. html/template escapes this value correctly wherever it lands, but the
// page also *shows* it as an address the subscriber is meant to type into a
// console or a router, and serverDNS can come from r.Host — which Go's Host
// validation lets through with ' ( ) and , intact. Filtering keeps the displayed
// address readable instead of turning junk into escaped junk.
func safeHostDisplay(s string) string {
	if len(s) > 253 {
		s = s[:253]
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
			b.WriteByte(c)
		case c == '.' || c == '-' || c == ':' || c == '[' || c == ']':
			b.WriteByte(c)
		}
	}
	return b.String()
}

// portalData is everything the subscriber portal renders.
//
// It exists so the page is filled in by html/template instead of by string
// replacement. The previous renderer pasted values into raw HTML and had to
// remember, at each of ~30 uses, which context it was pasting into: HTML text, an
// attribute, a JS string literal inside a click-handler attribute, a CSS length. It
// escaped four of them by hand and left the rest — the UUID inside the copy
// handler's argument and the token inside its fetch URL among them — relying on
// those values only ever being generated server-side. html/template picks the
// escaper from the surrounding markup, so that assumption stops being load-bearing.
//
// The JS-string context is gone entirely now: nothing on the page is a script
// argument, because every value a control acts on is a data- attribute and the
// handlers live in /js/portal.js.
type portalData struct {
	// The negotiated presentation. Lang and Dir land in <html lang> and <html dir>;
	// Theme lands in data-theme, which is what makes portal.css's light palette
	// reachable at all. IsFa and IsLight exist because the two toggle links have to be
	// written out as literal branches: a class attribute on this page may not contain a
	// template action (portal_assets_test.go reads the literal attribute), so the
	// "switch to English" and "switch to light" markup cannot be built from a value.
	Lang    string
	Dir     string
	Theme   string
	IsFa    bool
	IsLight bool

	// T is the whole bundle. Every word on the page comes through it, which is what
	// keeps the two languages from drifting: a field the template reads must exist in
	// both bundles or the package will not compile.
	T portalText

	// StatusLine is the sentence under the topbar; StatusWarn picks the caveat icon
	// over the success one, again as two literal branches.
	StatusLine string
	StatusWarn bool

	// ErrTitle and ErrNote are the error card's two lines.
	ErrTitle string
	ErrNote  string

	ClientIP  string
	ServerDNS string
	// ServerDNSSecondary is always "": single-DNS delivery
	// hands out only the Primary and the second field stays
	// empty on every device/network.
	ServerDNSSecondary string
	// Title is the customer's brand line from the subscription settings
	// ("RMD PANEL" when they never chose one), shown with their uploaded logo.
	Title string
	// HasLogo: a customer logo is stored and served at /sub-logo. Without
	// one the brand tile shows the R fallback mark.
	HasLogo bool
	// LogoURL is the logo this page may show: /sub-logo for the
	// master's own users, the reseller's own data URL for theirs
	// (round 34). Validated on save; template.URL because the
	// value is a data URL html/template would otherwise filter.
	LogoURL template.URL
	// NeutralBrand: reseller-owned client; never show master logo/brand.
	NeutralBrand bool
	// Version is the running build, for the footer. It is a field rather than a
	// literal in the template: the footer carried "v2.0.0-beta [WhitePrivateDns]" as
	// text through two releases after that version shipped, so every subscriber
	// of a v2.1 install was told the wrong version when they reported a problem.
	Version string
	// DoHPort and DoTPort are the operator-configured transport ports. The
	// template used to hardcode 8443/853 (v2.1.0 B-17 remediation), handing
	// every subscriber of a port-moved install a copy button for a dead
	// endpoint.
	DoHPort int
	DoTPort int
	// ThemeCSS is the operator's custom stylesheet, already sanitised and
	// wrapped in its own <style> element (or empty). template.HTML, not
	// template.CSS: a CSS value outside a <style> element renders as
	// visible escaped text ("style> :root{...} </style>" printed at the
	// top of the subscription page). The sanitiser is the defence.
	ThemeCSS template.HTML
	// ServerHost is what DoT and DoH have to be addressed by: the configured
	// domain when there is one, falling back to ServerDNS when there is not.
	//
	// These cannot share one field. Plain DNS on port 53 takes an IP and only an
	// IP — a hostname in a router's DNS box or a PS5's network settings resolves
	// nowhere, since resolving it is what the address is for. DoT is the mirror
	// image: Android's Private DNS field accepts a hostname only and rejects an
	// address outright, and the TLS handshake needs a name to match against the
	// certificate anyway. Rendering ServerDNS in both places, which is what this
	// page did, handed every Android user an IP that their phone silently refuses.
	ServerHost string
	// HasDomain reports whether ServerHost is an advertised,
	// ready Private DNS hostname (valid certificate + ready
	// listener), so the instructions never show a name that
	// cannot work.
	HasDomain bool
	// Private DNS contract display (private_dns.go).
	PrivateDNSReady bool
	CertStatusLabel string
	DoHURL          string
	DoTReady        bool
	DoHReady        bool
	// DNS connection test first paint; portal.js refreshes it
	// from /api/sub/<token> dns_test.
	TestSeen       bool
	TestLastSeen   string
	TestProtocol   string
	TestCurrentIP  string
	TestRegistered bool
	TestAPIPath    string
	// Plain-path verdict + refused diagnosis + exact next
	// steps (private_dns.go dnsTestForClient).
	TestPlainVerified bool
	TestDiagnosis     string
	TestNextSteps     []string

	Name  string
	ID    string
	UUID  string
	Token string

	// RegisterAPIPath is the endpoint the register card posts to, built with
	// the token already in it. The secret itself is typed by the subscriber —
	// the page never carries it, so the portal link stays read-only material.
	RegisterAPIPath string
	// IPRegisterNoPassword: master opt-in — the register card
	// renders no secret label/field/hint at all.
	IPRegisterNoPassword bool

	TrafficDisplay   string
	TrafficRemaining string
	// TrafficPercent is a plain decimal because it lands in a CSS length.
	TrafficPercent string
	// TrafficUnlimited: no quota, so the meter is an indeterminate
	// progressbar — a numeric aria-valuenow of 0 would read as
	// "0% used" for an unlimited plan.
	TrafficUnlimited bool

	ExpiresAt string
	Days      int
	Hours     int
	Mins      int
	// ExpiresUnix is the same instant as a unix second, handed to the page so the
	// countdown can actually count. Days/Hours/Mins are the first paint — correct
	// before any script runs — and this is what keeps them correct afterwards.
	// Zero for a lifetime plan, which is also what tells portal.js there is nothing
	// to tick.
	ExpiresUnix int64
	// Lifetime selects the ∞ cell over the three countdown boxes. It used to render
	// as "9999 روز", which reads as a bug to the person paying for the plan.
	Lifetime bool

	// Policies holds display labels of the games actually enabled for
	// this subscription (known gaming categories only, and only while
	// the server has them on).
	Policies []string
	// PoliciesInherit is true only for a real inheritance: the client
	// carries no explicit selection AND the server has at least one
	// game enabled to inherit. An explicit selection that resolves to
	// nothing (only locked/unknown/disabled entries — a stored "none"
	// included) is NOT inheritance and must not claim every game.
	PoliciesInherit bool

	// The recurring-quota figures, taken from the daemon's own view of the record
	// rather than worked out here. A subscriber whose plan renews on the 31st needs
	// to be told the same date the resolver will actually reset on, and February is
	// where a second implementation of that arithmetic stops agreeing.
	//
	// HasCycle selects the row: an account with no cycle gets no promise of a reset,
	// because for it there is none — a spent limit stays spent until an operator
	// clears it.
	QuotaExceeded bool
	ClientActive  bool
	IPBound       bool
	// ProfileLabel is the subscriber's profile: gaming only (legacy
	// social/combined records display as gaming).
	ProfileLabel string
	// Slogan/NeonCSS are the panel customer's branding.
	Slogan      string
	NeonCSS     template.HTML
	HasCycle    bool
	CycleLabel  string
	NextResetAt string
}

// The portal's two pages are parsed once, at startup. A parse failure is a typo
// in a constant in this file — a programming error, not a runtime condition — so
// it should stop the binary rather than surface on a subscriber's first visit.
var (
	portalErrorTpl = template.Must(template.New("portal-error").Parse(portalErrorHTML))
	portalPageTpl  = template.Must(template.New("portal-page").Parse(portalPageHTML))
)

// renderPortal executes a portal template into a buffer before writing a byte of
// it. Executing straight into the ResponseWriter would commit 200 OK and half a
// page before a mid-template failure, leaving the subscriber looking at markup
// that stops inside a tag; buffering turns that into a clean 500 instead.
func renderPortal(w http.ResponseWriter, code int, tpl *template.Template, data portalData) {
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		log.Printf("[WEB] subscriber portal template %q failed: %v", tpl.Name(), err)
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

// wrapThemeCSS builds the <style> element the templates embed after the
// built-in stylesheet. An empty stylesheet produces an empty string, so a
// deployment with no branding emits no element at all. Callers pass CSS that
// has already been through SanitizeThemeCSS; the wrapper adds no trust.
func wrapThemeCSS(css string) template.HTML {
	if strings.TrimSpace(css) == "" {
		return ""
	}
	if !strings.Contains(css, "--cyan-text") {
		if cyan := themeCSSVar(css, "--cyan"); cyan != "" {
			css += "\n:root{--cyan-text:" +
				readableAccentTextOn(cyan, themeCSSVar(css, "--bg")) + "}"
		}
	}
	return template.HTML("<style>\n" + css + "\n</style>")
}

// themeCSSVar reads one #rrggbb custom property out of sanitised
// theme CSS ("" when absent or not a plain hex colour).
func themeCSSVar(css, name string) string {
	idx := strings.Index(css, name+":")
	if idx < 0 {
		return ""
	}
	rest := strings.TrimSpace(css[idx+len(name)+1:])
	if len(rest) < 7 {
		return ""
	}
	return normalizeNeon(rest[:7])
}

// portalClientActive / portalIPBound drive the two status pills
// from the real record: enabled, unexpired, quota left; and the
// detected address actually present in the allowed list.
func portalClientActive(client *database.Client, quotaExceeded bool, now time.Time) bool {
	return client != nil && client.Enabled && !quotaExceeded &&
		(client.ExpiresAt.IsZero() || client.ExpiresAt.After(now))
}

func portalIPBound(allowed []string, current string) bool {
	cur := net.ParseIP(strings.TrimSpace(current))
	if cur == nil {
		return false
	}
	for _, ip := range allowed {
		if bound := net.ParseIP(strings.TrimSpace(ip)); bound != nil && bound.Equal(cur) {
			return true
		}
	}
	return false
}

// portalNeonCSS turns a validated brand neon into the variables
// portal.css actually consumes (--cyan and derivatives), with
// --on-accent chosen by relative luminance so text on the accent
// stays readable for light and dark neons alike.
//
// The neon is scoped to the dark theme only: portal.css already
// darkens --cyan for the light theme (#0e7490), and a raw neon
// (the default turquoise measures 1.81:1 on the light page) must
// never override that. --cyan-deep is the far end of the primary
// button gradient, so it moves AWAY from the button text colour:
// lightened when the text is near-black, darkened when it is
// white — a fixed darken left purple/pink neons with neither
// text colour readable across the whole gradient.
func portalNeonCSS(neon string) template.HTML {
	neon = normalizeNeon(neon)
	if neon == "" {
		return ""
	}
	onAccent := onAccentFor(neon)
	deep := "color-mix(in srgb," + neon + " 68%,black)"
	if onAccent == "#041016" {
		deep = "color-mix(in srgb," + neon + " 78%,white)"
	}
	return template.HTML("<style>:root:not([data-theme='light']){--accent:" + neon + ";--neon:" + neon + ";--cyan:" + neon +
		";--cyan-text:" + readableAccentText(neon) +
		";--cyan-deep:" + deep +
		";--line:color-mix(in srgb," + neon + " 32%,transparent)" +
		";--wash-top:color-mix(in srgb," + neon + " 22%,transparent)" +
		";--on-accent:" + onAccent + "}</style>")
}

// onAccentFor picks near-black or white text for a hex accent by
// WCAG relative luminance (contrast against both candidates).
func onAccentFor(hex string) string {
	hex = normalizeNeon(hex)
	if hex == "" {
		return "#041016"
	}
	lin := func(v int) float64 {
		c := float64(v) / 255
		if c <= 0.03928 {
			return c / 12.92
		}
		return math.Pow((c+0.055)/1.055, 2.4)
	}
	parse := func(i int) int {
		n := 0
		fmt.Sscanf(hex[i:i+2], "%02x", &n)
		return n
	}
	l := 0.2126*lin(parse(1)) + 0.7152*lin(parse(3)) + 0.0722*lin(parse(5))
	// Contrast with white vs near-black (#041016, L≈0.004).
	if (l+0.05)/0.054 >= 1.05/(l+0.05) {
		return "#041016"
	}
	return "#ffffff"
}

// readableAccentText clamps a custom neon used AS TEXT on the dark
// portal panel: a very dark neon (near-black, deep navy) is
// lightened toward white in small steps until it reaches 4.5:1
// against the dark panel (#0d1426). The neon itself still fills
// buttons/gradients (with --on-accent text); only the text/link
// variant moves, so a dark brand colour stays recognisable
// without becoming unreadable. This is the host panel's
// readable_accent_color(accent, bg) with the dark panel as bg.
func readableAccentText(hex string) string {
	return readableAccentTextOn(hex, "#0d1426")
}

// readableAccentTextOn is readableAccentText against an arbitrary
// background: subscription themes carry their own --bg, and a light
// theme's accent must DARKEN toward black (the liquid-glass-light
// blue measures 4.43:1 raw on its bg), a dark theme's lighten.
func readableAccentTextOn(hex, bg string) string {
	hex = normalizeNeon(hex)
	if hex == "" {
		return "#38bdf8"
	}
	bg = normalizeNeon(bg)
	if bg == "" {
		bg = "#0d1426"
	}
	parse := func(h string, i int) int {
		n := 0
		fmt.Sscanf(h[i:i+2], "%02x", &n)
		return n
	}
	lum := func(r, g, b int) float64 {
		lin := func(v int) float64 {
			c := float64(v) / 255
			if c <= 0.03928 {
				return c / 12.92
			}
			return math.Pow((c+0.055)/1.055, 2.4)
		}
		return 0.2126*lin(r) + 0.7152*lin(g) + 0.0722*lin(b)
	}
	r, g, b := parse(hex, 1), parse(hex, 3), parse(hex, 5)
	bgLum := lum(parse(bg, 1), parse(bg, 3), parse(bg, 5))
	// Mix away from the background: toward white on dark, black on light.
	target := 255
	if bgLum > 0.18 {
		target = 0
	}
	for step := 0; step <= 25; step++ {
		f := float64(step) * 0.04
		mix := func(v int) int {
			return int(float64(v)*(1-f) + float64(target)*f + 0.5)
		}
		mr, mg, mb := mix(r), mix(g), mix(b)
		cl := lum(mr, mg, mb)
		hi, lo := cl, bgLum
		if lo > hi {
			hi, lo = lo, hi
		}
		if (hi+0.05)/(lo+0.05) >= 4.5 {
			return fmt.Sprintf("#%02x%02x%02x", mr, mg, mb)
		}
	}
	if target == 0 {
		return "#000000"
	}
	return "#ffffff"
}

// applyNeutralPortalBrand strips every master-brand value from
// the page data: title, subtitle (product name + version),
// slogan, neon, theme CSS, logo and the footer version. The
// neutral title is the only brand line left.
func applyNeutralPortalBrand(data *portalData, lang string, t portalText) {
	if lang == portalLangFa {
		data.T.Subtitle = "سرویس دامنه‌شکن کم‌تأخیر"
	} else {
		data.T.Subtitle = "Low-Latency Gaming DNS Engine"
	}
	data.NeutralBrand = true
	data.HasLogo = false
	data.LogoURL = ""
	data.Title = t.NeutralTitle
	data.Slogan = ""
	data.NeonCSS = ""
	data.ThemeCSS = ""
	data.Version = ""
}

// applyResellerPortalBrand starts from neutral, then layers only
// the reseller's own branding. A deleted/unreadable reseller
// record leaves the neutral page — never the master brand.
func (ws *WebServer) applyResellerPortalBrand(data *portalData, resellerID, lang string, t portalText) {
	applyNeutralPortalBrand(data, lang, t)
	if ws.db == nil {
		return
	}
	reseller, err := ws.db.GetReseller(resellerID)
	if err != nil || reseller == nil {
		return
	}
	if css := ws.resellerThemeCSS(reseller); css != "" {
		data.ThemeCSS = wrapThemeCSS(css)
	}
	data.Slogan = reseller.SubSlogan
	if neon := normalizeNeon(reseller.NeonColor); neon != "" {
		data.NeonCSS = portalNeonCSS(neon)
	}
	if reseller.BrandName != "" {
		data.Title = reseller.BrandName
	}
	if reseller.SubLogoData != "" {
		// Re-validate at render: a legacy/corrupt stored value
		// never reaches the page.
		if logo, err := validateImageDataURL(
			reseller.SubLogoData, maxResellerLogoBytes); err == nil {
			data.HasLogo = true
			data.LogoURL = template.URL(logo)
		}
	}
}

// renderIPResultPage writes either the subscriber portal or the error page.
//
// Language and theme are resolved here, before either template runs, because the error
// page carries no script at all and must not start carrying one — there is nothing on
// it to operate, and an inline script is exactly what the CSP does not have to be
// relaxed for today. A ?lang= or ?theme= in the URL both switches and remembers; a
// cookie carries it to the next visit; a first visit with neither falls back to
// Accept-Language for the language and to dark for the theme.
//
// Nothing here escapes by hand: every field of portalData is inserted by html/template,
// which picks the escaper from the surrounding markup. The one exception is ServerDNS,
// filtered by safeHostDisplay because the page shows it as an address to type into a
// console — see that function's comment.
func (ws *WebServer) renderIPResultPage(w http.ResponseWriter, r *http.Request, status portalStatus, clientIP string, client *database.Client, serverDNS string) {
	lang := negotiatePortalLang(w, r, ws.loadPanelBrand().Language)
	theme := negotiatePortalTheme(w, r)
	noPassword := ws.ipRegisterNoPassword()
	t := portalBundleFor(lang, noPassword)
	// The subtitle names the running build. It used to be a literal in the
	// template, so every release after v2.0.0-beta still told subscribers they
	// were on v2.0.0-beta; formatting it here keeps one source of truth.
	t.Subtitle = fmt.Sprintf(t.Subtitle, version.Display())

	// Two requests for the same URL now legitimately differ by cookie and by
	// Accept-Language. Saying so keeps a cache in front of this from serving one
	// subscriber's language to another — and the panel is routinely put behind one.
	w.Header().Add("Vary", "Cookie")
	w.Header().Add("Vary", "Accept-Language")

	data := portalData{
		Lang:      lang,
		Dir:       portalDir(lang),
		Theme:     theme,
		IsFa:      lang == portalLangFa,
		IsLight:   theme == portalThemeLight,
		T:         t,
		ClientIP:  clientIP,
		ServerDNS: safeHostDisplay(serverDNS),
		Title:     ws.portalBrandTitle(),
		HasLogo:   ws.HasSubscriptionLogo(),
		LogoURL:   "/sub-logo",
		Version:   version.Display(),
		DoHPort:   dohPortForDisplay(ws.dnsCfg),
		DoTPort:   dotPortForDisplay(ws.dnsCfg),
		// The operator's stylesheet lands after the built-in one, pre-sanitised:
		// <style>/<script> tags escaped, @import and external url() stripped, so
		// the page a subscriber loads cannot be turned into a data-exfiltration
		// surface by a reseller's "branding". Empty renders nothing.
		ThemeCSS: wrapThemeCSS(SanitizeThemeCSS(ws.subSettings.Snapshot().ThemeCSS)),
		Slogan:   ws.panelBrandView().Slogan,
		// template.HTML, not template.CSS: a CSS value outside a <style>
		// element renders as visible escaped text. NeonColor is a
		// validated #rrggbb, so interpolating it is safe.
		NeonCSS:              portalNeonCSS(ws.panelBrandView().NeonColor),
		IPRegisterNoPassword: noPassword,
	}
	// Primary/Secondary pair: the serving node's distinct
	// addresses, else single-address with an empty secondary
	// (round 22) — never a repeat, a public resolver, another
	// node, the master (for a reseller client), a hostname or
	// 127.0.0.1. Empty primary renders the not-ready state.
	primary, secondary := ws.dnsPairForClient(client, data.ServerDNS)
	data.ServerDNS = safeHostDisplay(primary)
	// Single-DNS delivery: the second field is always empty,
	// whatever a stored/reported second address says.
	_ = secondary
	data.ServerDNSSecondary = ""

	// A reseller-owned client NEVER sees master branding — title,
	// slogan, neon, theme CSS, logo or version — even when the
	// reseller record is gone (deleted reseller: the old code
	// skipped this whole block and rendered the master brand) and
	// even when the reseller set a brand name but no
	// slogan/neon/theme (master values used to leak through the
	// gaps). Round 87: the same rule covers the error pages. An
	// expired reseller client keeps its owner's brand (the handler
	// passes the client through), and an unknown token opened on a
	// reseller's dedicated domain carries that domain owner's
	// brand — the master brand must not appear on a reseller
	// domain just because the token did not resolve.
	brandOwner := ""
	if client != nil {
		brandOwner = client.OwnerResellerID
	}
	if domainOwner := ws.customDomainOwner(landingHostKey(r.Host)); domainOwner != "" &&
		(client == nil || client.OwnerResellerID != domainOwner) {
		brandOwner = domainOwner
	}
	if brandOwner != "" {
		ws.applyResellerPortalBrand(&data, brandOwner, lang, t)
	}
	// The one Private DNS contract: hostname only with a valid
	// certificate and a ready listener, dot_domain respected,
	// no master name for a reseller buyer.
	contract := ws.privateDNSForClient(client)
	data.ServerHost = safeHostDisplay(contract.Hostname)
	data.HasDomain = contract.Ready
	data.PrivateDNSReady = contract.Ready
	data.DoHURL = contract.DoHURL
	data.DoTReady = contract.DoTReady
	data.DoHReady = contract.DoHReady
	switch contract.CertStatus {
	case "valid":
		data.CertStatusLabel = t.CertStatusValid
	case "expired":
		data.CertStatusLabel = t.CertStatusExpired
	case "not_covering", "self_signed":
		data.CertStatusLabel = t.CertStatusNotCover
	case "listener_down":
		data.CertStatusLabel = t.CertStatusListener
	default:
		data.CertStatusLabel = t.CertStatusMissing
	}
	if client != nil {
		test := ws.dnsTestForClientLang(client, clientIP, contract, lang)
		data.TestSeen = test.Seen
		data.TestLastSeen = test.LastSeenAt
		data.TestProtocol = test.Protocol
		data.TestCurrentIP = test.CurrentIP
		data.TestRegistered = test.IPRegistered
		data.TestPlainVerified = test.PlainDNSVerified
		data.TestDiagnosis = test.Diagnosis
		data.TestNextSteps = test.NextSteps
		data.TestAPIPath = "/api/sub/" + client.Token
	}

	if !status.ok() || client == nil {
		if client == nil && brandOwner == "" {
			// Unknown token with no reseller domain owner: the
			// owner is unknowable, and this link is routinely a
			// reseller's buyer's. Default to the neutral brand —
			// never the master title/logo/slogan/neon/theme/version.
			// (With a domain owner, applyResellerPortalBrand above
			// already set that reseller's brand; do not clobber it.)
			applyNeutralPortalBrand(&data, lang, t)
		}
		data.ErrTitle, data.ErrNote = status.errText(t)
		renderPortal(w, status.httpStatus(), portalErrorTpl, data)
		return
	}
	view := ws.clients.ViewClient(client)
	data.ClientActive = portalClientActive(client, view.QuotaExceeded, time.Now())
	data.IPBound = portalIPBound(client.AllowedIPs, clientIP)
	data.StatusLine = status.line(t)
	data.StatusWarn = status.warn()

	data.ProfileLabel = t.ProfileGaming
	data.Name = client.Name
	data.ID = client.ID
	data.UUID = client.UUID
	data.Token = client.Token
	data.RegisterAPIPath = "/ip/" + client.Token

	// The stored counter is only as fresh as the last flush. Quota enforcement uses
	// the live total, so showing the stored one meant a subscriber whose traffic had
	// already been cut off could read a page that still promised them quota. The
	// decorated copy also carries the daemon's own answer to "is this account over"
	// and "when does the allowance return", neither of which this page should be
	// working out for itself.
	usedMB := float64(view.TrafficUsedBytes) / (1024 * 1024)
	usedGB := usedMB / 1024
	limitGB := view.TrafficLimitGB
	data.QuotaExceeded = view.QuotaExceeded
	percent := 0.0
	data.TrafficDisplay = fmt.Sprintf("%s / %s", formatBytesUnit(view.TrafficUsedBytes), t.Unlimited)
	data.TrafficRemaining = t.Unlimited
	data.TrafficUnlimited = limitGB <= 0

	if limitGB > 0 {
		percent = (usedGB / limitGB) * 100.0
		if percent > 100.0 {
			// The bar is a CSS width; a subscriber over quota must not push it
			// past the track.
			percent = 100.0
		}
		remainingGB := limitGB - usedGB
		if remainingGB < 0 {
			remainingGB = 0
		}
		data.TrafficDisplay = fmt.Sprintf("%.2f GB / %.1f GB", usedGB, limitGB)
		data.TrafficRemaining = fmt.Sprintf("%.2f GB %s", remainingGB, t.WordRemaining)
	}
	data.TrafficPercent = fmt.Sprintf("%.1f", percent)

	// The renewal promise, and only when there is one to make. A limit with no cycle
	// gets no row at all: telling a subscriber their volume "returns" when nothing
	// will return it is the one thing worse than saying nothing.
	if label, ok := trafficCycleLabel(client.TrafficResetCycle, t); ok && limitGB > 0 && view.NextTrafficReset != nil {
		data.HasCycle = true
		data.CycleLabel = label
		data.NextResetAt = formatDateTimeTehran(*view.NextTrafficReset, lang == portalLangFa)
	}

	data.ExpiresAt = t.LifetimeLabel
	data.Lifetime = true
	if !client.ExpiresAt.IsZero() {
		data.ExpiresAt = formatDateTimeTehran(client.ExpiresAt, lang == portalLangFa)
		data.ExpiresUnix = client.ExpiresAt.Unix()
		data.Lifetime = false
		if remaining := time.Until(client.ExpiresAt); remaining > 0 {
			data.Days = int(remaining.Hours() / 24)
			data.Hours = int(remaining.Hours()) % 24
			data.Mins = int(remaining.Minutes()) % 60
		}
	}

	// Display labels only: "enable_riot" reads as "RIOT" on the page.
	// Only a known gaming category the server currently has enabled
	// earns a chip: locked/social entries, unknown identifiers (a
	// stored "none" rendered a literal NONE chip) and games the
	// operator switched off globally are not enabled for anyone.
	gameEnabled := func(key string) bool {
		if ws.matcher != nil {
			return ws.matcher.IsRuleEnabled(key)
		}
		return matcher.DefaultRuleEnabled(key)
	}
	// Read the stored selection raw: LookupByToken's gaming migration
	// strips locked entries from its copy, which would turn an
	// explicit locked-only selection into a false "inherit all".
	storedPolicies := client.CustomPolicies
	if ws.db != nil && client.ID != "" {
		if stored, err := ws.db.GetClientRaw(client.ID); err == nil && stored != nil {
			storedPolicies = stored.CustomPolicies
		}
	}
	explicit := false
	seen := map[string]bool{}
	for _, p := range storedPolicies {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		// enable_downloads is the download switch, not a category:
		// a downloads-only selection inherits every game in the
		// matcher (hasPolicy, round 9), so it must not read as an
		// explicit no-game selection here either.
		if p == "enable_downloads" {
			continue
		}
		// Any other real entry is an explicit selection, even one
		// that resolves to nothing: it blocks inheritance in the
		// matcher (hasPolicy), so the page must not claim
		// "all games" for it.
		explicit = true
		if !matcher.IsGamePolicy(p) || !gameEnabled(p) {
			continue
		}
		label := strings.ToUpper(strings.ReplaceAll(strings.TrimPrefix(p, "enable_"), "_", " "))
		if seen[label] {
			continue
		}
		seen[label] = true
		data.Policies = append(data.Policies, label)
	}
	if !explicit {
		// Real inheritance only when there is something to inherit:
		// every game off on the server means no game is enabled.
		for _, key := range matcher.GamePolicyKeys() {
			if gameEnabled(key) {
				data.PoliciesInherit = true
				break
			}
		}
	}

	renderPortal(w, status.httpStatus(), portalPageTpl, data)
}

// portalErrorHTML is shown for an unknown token or an expired subscription. It
// keeps the 200 status the previous renderer used: the page is the answer, and a
// 404 here would only make a reseller's customer think the link is broken rather
// than their plan finished.
//
// It carries no script at all — there is nothing on it to operate — and shares
// /css/portal.css with the page below. That is also why language and theme are
// resolved on the server: with no script here, a client-side preference would leave
// this page permanently in one language and one palette, and it is the page a
// subscriber whose plan just ended is most likely to be reading.
const portalErrorHTML = `<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Dir}}" data-theme="{{.Theme}}">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="dark light">
  <meta name="robots" content="noindex, nofollow">
  <title>{{.T.ErrDocTitle}} — {{.Title}}</title>
  {{- if .HasLogo}}<link rel="icon" href="{{.LogoURL}}">{{else if not .NeutralBrand}}<link rel="icon" href="/brand/rmd-panel-mark.svg">{{end}}
  <link rel="stylesheet" href="/css/portal.css">
  {{.NeonCSS}}
  {{.ThemeCSS}}
</head>
<body class="portal center">
  <div class="wrap wrap-narrow">
    <div class="card error-card">
      <div class="error-mark" aria-hidden="true"><i class="ico ico-x"></i></div>
      <div>
        <h1 class="title">{{.ErrTitle}}</h1>
        <p class="subtitle mono">{{.ErrNote}}</p>
      </div>
      <div class="error-box">
        <div class="label">{{.T.ErrIPLabel}}</div>
        <div class="value-lg value-bad mono">{{.ClientIP}}</div>
      </div>

      <!-- Both links are plain relative hrefs, so they work with no script and keep
           the token in the path. The handler writes a cookie when it sees the query,
           which is what carries the choice to the next visit and to the other page. -->
      <div class="tools">
        {{- if .IsFa}}
        <a class="btn" href="?lang=en" hreflang="en" title="{{.T.LangHint}}"><i class="ico ico-globe" aria-hidden="true"></i>English</a>
        {{- else}}
        <a class="btn" href="?lang=fa" hreflang="fa" title="{{.T.LangHint}}"><i class="ico ico-globe" aria-hidden="true"></i>فارسی</a>
        {{- end}}
        {{- if .IsLight}}
        <a class="btn" href="?theme=dark" title="{{.T.ThemeHint}}"><i class="ico ico-moon" aria-hidden="true"></i>{{.T.ThemeToDark}}</a>
        {{- else}}
        <a class="btn" href="?theme=light" title="{{.T.ThemeHint}}"><i class="ico ico-sun" aria-hidden="true"></i>{{.T.ThemeToLight}}</a>
        {{- end}}
      </div>

      <div class="footer">{{.Title}}{{if not .NeutralBrand}} · RMD PANEL {{.Version}}{{end}}</div>
    </div>
  </div>
</body>
</html>`

// portalPageHTML is the subscriber-facing page: identity, live IP, quota,
// countdown, the four DNS endpoints, and the per-device setup guides.
//
// Presentation lives in /css/portal.css and behaviour in /js/portal.js. Both used
// to be inline blocks inside this constant, layered on the 407 KB Tailwind Play-CDN
// JIT engine — so a reseller's customer, on a phone, on mobile data, on the page
// they are told to reopen every time their modem restarts, downloaded and ran
// 407 KB of JavaScript before this page had any styling at all. As external files
// they are 'self' (needing no CSP relaxation), ETagged and gzipped by static.go,
// and cached across visits instead of re-sent inside every page.
//
// Every value here is a field of portalData, and html/template picks the escaper
// from the surrounding markup — HTML text, an attribute, a CSS length. The
// JS-string context is gone: no value is a script argument any more, because each
// control carries what it acts on in a data- attribute.
const portalPageHTML = `<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Dir}}" data-theme="{{.Theme}}">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="dark light">
  <!-- The URL of this page contains the subscription token; it is not for indexing. -->
  <meta name="robots" content="noindex, nofollow">
  <title>{{.T.DocTitle}} - {{.Name}} | {{.Title}}</title>
  {{- if .HasLogo}}<link rel="icon" href="{{.LogoURL}}">{{else if not .NeutralBrand}}<link rel="icon" href="/brand/rmd-panel-mark.svg">{{end}}
  <link rel="stylesheet" href="/css/portal.css">
  {{.NeonCSS}}
  {{.ThemeCSS}}
</head>
<body class="portal">
  <div class="wrap">

    <div class="card topbar">
      <div class="brand">
        {{- if .HasLogo}}
        <div class="brand-logo brand-logo-img"><img src="{{.LogoURL}}" alt="{{.Title}}"></div>
        {{- else if not .NeutralBrand}}
        <div class="brand-logo brand-logo-img"><img src="/brand/rmd-panel-mark.svg" alt=""></div>
        {{- end}}
        <div class="brand-text">
          <div class="brand-row">
            <!-- The customer's brand line, not the generic bundle heading. Title
                 falls back to "RMD PANEL" when unset (see GetTitle), so an install
                 that never touched the setting still renders a name — but one
                 that did now sees it on the page a subscriber actually opens,
                 not only in the browser tab. -->
            <h1 class="title">{{.Title}}</h1>
            {{- if .ClientActive}}<span class="pill pill-ok" id="active-pill" data-active="{{.T.PillActive}}" data-expired="{{.T.PillExpired}}"><i class="ico ico-activity" aria-hidden="true"></i>{{.T.PillActive}}</span>{{else}}<span class="pill pill-bad" id="active-pill" data-active="{{.T.PillActive}}" data-expired="{{.T.PillExpired}}"><i class="ico ico-ban" aria-hidden="true"></i>{{.T.PillInactive}}</span>{{end}}
          </div>
          <p class="subtitle mono">{{.T.Subtitle}}</p>
          {{- if .Slogan}}<p class="subtitle">{{.Slogan}}</p>{{- end}}
        </div>
      </div>

      <!-- The two preference links are plain relative hrefs: they work with no script,
           they keep the token in the path, and the handler writes a cookie when it sees
           the query, which is what carries the choice to the next visit and to the
           error page. Only the sync button needs /js/portal.js. -->
      <div class="tools">
        {{- if .IsFa}}
        <a class="btn" href="?lang=en" hreflang="en" title="{{.T.LangHint}}"><i class="ico ico-globe" aria-hidden="true"></i>English</a>
        {{- else}}
        <a class="btn" href="?lang=fa" hreflang="fa" title="{{.T.LangHint}}"><i class="ico ico-globe" aria-hidden="true"></i>فارسی</a>
        {{- end}}
        {{- if .IsLight}}
        <a class="btn" href="?theme=dark" title="{{.T.ThemeHint}}"><i class="ico ico-moon" aria-hidden="true"></i>{{.T.ThemeToDark}}</a>
        {{- else}}
        <a class="btn" href="?theme=light" title="{{.T.ThemeHint}}"><i class="ico ico-sun" aria-hidden="true"></i>{{.T.ThemeToLight}}</a>
        {{- end}}
      </div>
    </div>

    <!-- What just happened, in one line. This is where a subscriber whose link was
         opened by a chat preview instead of by them is told the address was not
         registered and which button registers it. Two literal branches rather than one
         with a computed class: a class attribute here may not contain a template
         action, because portal_assets_test.go inventories the attribute as written. -->
    <div class="card">
      {{- if .StatusWarn}}
      <div class="hint"><i class="ico ico-warn" aria-hidden="true"></i>{{.StatusLine}}</div>
      {{- else}}
      <div class="hint"><i class="ico ico-check" aria-hidden="true"></i>{{.StatusLine}}</div>
      {{- end}}
    </div>


    <!-- The one write the portal still offers. In password mode the
         subscriber pastes what their provider handed them, so the link
         stays read-only material (Mantis C-03); in the master opt-in
         no-password mode no such field or text renders at all. The
         button posts to the /ip/<token> API, and the toast + the
         detected-IP value update from its JSON. -->
    <div class="card" id="register-card">
      <h2 class="hd-title"><i class="ico ico-refresh" aria-hidden="true"></i>{{.T.CardRegister}}</h2>
      {{- if not .IPRegisterNoPassword}}
      <label class="label" for="register-secret">{{.T.LabelSecret}}</label>
      {{- end}}
      <label class="label" id="manual-ip-label" for="manual-ip">{{.T.LabelManualIP}}</label>
      <div class="reg-row">
        {{- if not .IPRegisterNoPassword}}
        <input type="password" id="register-secret" class="reg-input" autocomplete="off"
               placeholder="{{.T.PlaceholderSecret}}" dir="ltr" aria-describedby="register-error">
        {{- end}}
        <input type="text" id="manual-ip" class="reg-input" autocomplete="off" inputmode="decimal"
               placeholder="{{.T.PlaceholderManualIP}}" dir="ltr" aria-label="{{.T.LabelManualIP}}">
        <button type="button" class="btn btn-primary" id="register-btn" data-reg="{{.RegisterAPIPath}}"><i class="ico ico-refresh" aria-hidden="true"></i>{{.T.BtnRegister}}</button>
      </div>
      <div class="form-error is-gone" id="register-error" role="alert"></div>
      {{- if .IPRegisterNoPassword}}
      <div class="hint"><i class="ico ico-info" aria-hidden="true"></i>{{.T.HintNoPassword}}</div>
      {{- else}}
      <div class="hint"><i class="ico ico-info" aria-hidden="true"></i>{{.T.HintSecret}}</div>
      {{- end}}
    </div>


    <div class="grid2">

      <div class="card">
        <div class="hd">
          <h2 class="hd-title">{{.T.CardIdentity}}</h2>
          <span class="pill pill-info mono">ID: {{.ID}}</span>
        </div>
        <div>
          <div class="label">{{.T.LabelAccount}}</div>
          <div class="value-lg">{{.Name}}</div>
        </div>
        <div>
          <div class="label">{{.T.LabelProfile}}</div>
          <div class="value-lg">{{.ProfileLabel}}</div>
        </div>
        <div>
          <div class="label">{{.T.LabelUUID}}</div>
          <div class="copy-row">
            <span class="copy-row-val" title="{{.UUID}}">{{.UUID}}</span>
            <button type="button" class="copy-btn" data-copy="{{.UUID}}" data-copied="{{.T.CopiedUUID}}">{{.T.BtnCopy}}</button>
          </div>
        </div>
      </div>

      <div class="card">
        <div class="hd">
          <h2 class="hd-title">{{.T.CardIPStatus}}</h2>
          {{- if .IPBound}}<span class="pill pill-ok" id="bound-pill" data-bound="{{.T.PillBound}}" data-unbound="{{.T.PillUnbound}}"><i class="ico ico-check" aria-hidden="true"></i>{{.T.PillBound}}</span>{{else}}<span class="pill pill-bad" id="bound-pill" data-bound="{{.T.PillBound}}" data-unbound="{{.T.PillUnbound}}"><i class="ico ico-warn" aria-hidden="true"></i>{{.T.PillUnbound}}</span>{{end}}
        </div>
        <div>
          <div class="label">{{.T.LabelDetectedIP}}</div>
          <div class="value-lg value-ip mono" id="detected-ip">{{.ClientIP}}</div>
        </div>
        <div class="hint"><i class="ico ico-info" aria-hidden="true"></i>{{.T.HintModem}}</div>
      </div>

    </div>


    <div class="grid2">

      <div class="card">
        <div class="row">
          <h2 class="hd-title"><i class="ico ico-chart" aria-hidden="true"></i>{{.T.CardTraffic}}</h2>
          <span class="figure mono" id="traffic-display">{{.TrafficDisplay}}</span>
        </div>

        <!-- The one server-rendered CSS value on the page. The exact spelling
             "width: N.N%", with the percent sign outside the action, is what
             html/template's CSS filter accepts; a value that carries its own '%'
             is rejected and the bar renders at zero width for every subscriber. -->
        {{- if .TrafficUnlimited}}
        <div class="meter" id="traffic-meter" role="progressbar" aria-label="{{.T.CardTraffic}}" aria-valuetext="{{.T.Unlimited}}">
          <div class="meter-fill" id="traffic-fill" style="width: {{.TrafficPercent}}%"></div>
        </div>
        {{- else}}
        <div class="meter" id="traffic-meter" role="progressbar" aria-label="{{.T.CardTraffic}}" aria-valuemin="0" aria-valuemax="100" aria-valuenow="{{.TrafficPercent}}">
          <div class="meter-fill" id="traffic-fill" style="width: {{.TrafficPercent}}%"></div>
        </div>
        {{- end}}

        <div class="split">
          <span>{{.T.LabelRemaining}}</span>
          <!-- data-word / data-unlimited hand the script the two fragments it needs to
               re-render this line after a sync. They are the same bundle fields Go used
               for the first paint, so pressing the button cannot change the wording —
               only the number. -->
          <span class="split-strong" id="traffic-remaining"
                data-word="{{.T.WordRemaining}}"
                data-unlimited="{{.T.Unlimited}}">{{.TrafficRemaining}}</span>
        </div>

        {{- if .HasCycle}}
        <!-- Only rendered for a plan that actually renews. The date is the daemon's
             own next boundary, not one recomputed here: a plan anchored on the 31st
             skips to the 28th in February and back to the 31st in March, and a
             second implementation of that is a second answer. -->
        <div class="split">
          <span>{{.T.LabelAutoRenew}} ({{.CycleLabel}}):</span>
          <span class="split-strong mono">{{.NextResetAt}}</span>
        </div>
        {{- end}}

        <!-- Both branches render the same element with the same id; only the hidden
             state differs, because /js/portal.js toggles it after a sync and cannot
             toggle what is not on the page. A class attribute must not be built from
             a template action — the class inventory in portal_assets_test.go reads
             the literal attribute — so this is written out twice rather than once
             with a conditional token. -->
        {{- if .QuotaExceeded}}
        <div class="row"><span class="pill pill-bad" id="quota-pill"><i class="ico ico-ban" aria-hidden="true"></i>{{.T.PillQuotaSpent}}</span></div>
        {{- else}}
        <div class="row"><span class="pill pill-bad is-gone" id="quota-pill"><i class="ico ico-ban" aria-hidden="true"></i>{{.T.PillQuotaSpent}}</span></div>
        {{- end}}
      </div>


      <div class="card">
        <h2 class="hd-title"><i class="ico ico-clock" aria-hidden="true"></i>{{.T.CardCountdown}}</h2>

        {{- if .Lifetime}}
        <div class="count-inf"><i class="ico ico-infinity" aria-hidden="true"></i>{{.ExpiresAt}}</div>
        {{- else}}
        <!-- data-expires is a unix second. The three numbers below are the first
             paint — server-rendered, correct before any script runs — and the ids
             are what /js/portal.js rewrites every 30 seconds so they keep counting
             for a subscriber who leaves the page open. -->
        <div class="count3" data-expires="{{.ExpiresUnix}}">
          <div class="count-cell">
            <div class="count-num" id="cd-days">{{.Days}}</div>
            <div class="count-unit">{{.T.UnitDays}}</div>
          </div>
          <div class="count-cell">
            <div class="count-num" id="cd-hours">{{.Hours}}</div>
            <div class="count-unit">{{.T.UnitHours}}</div>
          </div>
          <div class="count-cell">
            <div class="count-num" id="cd-mins">{{.Mins}}</div>
            <div class="count-unit">{{.T.UnitMins}}</div>
          </div>
        </div>

        <div class="split">
          <span>{{.T.LabelEndDate}}</span>
          <span class="split-strong mono">{{.ExpiresAt}}</span>
        </div>
        {{- end}}
      </div>

    </div>


    <div class="card">
      <h2 class="hd-title"><i class="ico ico-gamepad" aria-hidden="true"></i>{{.T.CardPolicies}}</h2>
      <div class="chips">
        {{- if .Policies}}
        {{- range .Policies}}
        <span class="chip"><i class="ico ico-gamepad" aria-hidden="true"></i>{{.}}</span>
        {{- end}}
        {{- else if .PoliciesInherit}}
        <span class="chip chip-all"><i class="ico ico-star" aria-hidden="true"></i>{{.T.PolicyAll}}</span>
        {{- else}}
        <span class="chip"><i class="ico ico-ban" aria-hidden="true"></i>{{.T.PolicyNone}}</span>
        {{- end}}
      </div>
    </div>


    <div class="card">
      <div class="hd">
        <h2 class="hd-title"><i class="ico ico-globe" aria-hidden="true"></i>{{.T.CardEndpoints}}</h2>
        <span class="pill pill-mute">{{.T.HintTapCopy}}</span>
      </div>

      <!-- Each endpoint is a real button rather than a div with a click handler:
           that is what makes it reachable by keyboard and announced as a control,
           and there is no role/tabindex pair to keep in sync. What gets copied is
           data-copy, read by the delegated listener in /js/portal.js. -->
      {{- if .ServerDNS}}
      <div class="endpoints">
        <button type="button" class="copy-card" data-copy="{{.ServerDNS}}" data-copied="{{.T.CopiedPrimary}}">
          <span class="copy-card-top"><span>Primary DNS (IPv4):</span><span class="copy-card-tag"><i class="ico ico-clipboard" aria-hidden="true"></i>{{.T.BtnCopy}}</span></span>
          <span class="copy-card-val">{{.ServerDNS}}</span>
        </button>

      </div>
      <p class="para">{{.T.SingleDNSNote}}</p>
      {{- else}}
      <p class="para">{{.T.EndpointsNotReady}}</p>
      {{- end}}
      <div class="hd">
        <h2 class="hd-title">{{.T.CardPrivateDNS}}</h2>
        {{- if .PrivateDNSReady}}<span class="pill pill-ok">{{.T.PrivateDNSReady}}</span>{{else}}<span class="pill pill-bad">{{.T.PrivateDNSNotReady}}</span>{{end}}
      </div>
      {{- if .PrivateDNSReady}}
      <div class="endpoints">
        <button type="button" class="copy-card" data-copy="{{.ServerHost}}" data-copied="{{.T.CopiedPrivateDNS}}">
          <span class="copy-card-top"><span>{{.T.LabelPrivateDNSHost}}:</span><span class="copy-card-tag"><i class="ico ico-clipboard" aria-hidden="true"></i>{{.T.BtnCopy}}</span></span>
          <span class="copy-card-val">{{.ServerHost}}</span>
        </button>
      </div>
      {{- end}}
      <p class="para">{{.CertStatusLabel}}</p>
      {{- if .DoHURL}}<div class="snippet">DoH: <b>{{.DoHURL}}</b></div>{{end}}
    </div>

    <div class="card" id="dns-test-card">
      <div class="hd">
        <h2 class="hd-title"><i class="ico ico-activity" aria-hidden="true"></i>{{.T.CardDNSTest}}</h2>
        <button type="button" class="btn" id="dns-test-btn" data-test="{{.TestAPIPath}}">{{.T.BtnDNSTest}}</button>
      </div>
      <p class="para" id="dns-test-seen" data-seen="{{.T.DNSTestSeen}}" data-notseen="{{.T.DNSTestNotSeen}}">{{if .TestSeen}}{{.T.DNSTestSeen}}{{else}}{{.T.DNSTestNotSeen}}{{end}}</p>
      <div class="split"><span>{{.T.DNSTestLast}}</span><span class="split-strong mono" id="dns-test-last">{{.TestLastSeen}}</span></div>
      <div class="split"><span>{{.T.DNSTestProtocol}}</span><span class="split-strong mono" id="dns-test-protocol">{{.TestProtocol}}</span></div>
      <div class="split"><span>{{.T.DNSTestCurrentIP}}</span><span class="split-strong mono" id="dns-test-ip">{{.TestCurrentIP}}</span></div>
      <p class="para" id="dns-test-registered" data-registered="{{.T.DNSTestRegistered}}" data-unregistered="{{.T.DNSTestUnregistered}}">{{if .TestRegistered}}{{.T.DNSTestRegistered}}{{else}}{{.T.DNSTestUnregistered}}{{end}}</p>
      <div class="split"><span>{{.T.DNSTestTransports}}</span><span class="split-strong mono" id="dns-test-transports">DoT: {{if .DoTReady}}✓{{else}}—{{end}} · DoH: {{if .DoHReady}}✓{{else}}—{{end}} · DNS Changer: {{if .TestPlainVerified}}✓{{else}}—{{end}}</span></div>
      <p class="para" id="dns-test-diagnosis">{{.TestDiagnosis}}</p>
      <ol class="para" id="dns-test-next">{{range .TestNextSteps}}<li>{{.}}</li>{{end}}</ol>
      <div class="hint"><i class="ico ico-warn" aria-hidden="true"></i>{{.T.DNSTestScope}}</div>
    </div>

    <div class="card">
      <div class="hd">
        <h2 class="hd-title"><i class="ico ico-smartphone" aria-hidden="true"></i>{{.T.CardGuide}}</h2>
        <span class="hd-note">{{.T.GuideArrowNote}}</span>
      </div>

      <!-- Device tutorials as an accordion inside the subscription page
           (there is no separate tutorial page): native <details>, so it
           works with no script, in both languages and every portal theme
           (colours come from the theme variables in portal.css). The idea
           is a per-device walkthrough; every step names only what this
           panel really does — register the IP on this page, copy the DNS
           above, set it manually on the device. No app to install. -->
      <ol class="steps">
        {{- range .T.GuideSteps}}
        <li>{{.}}</li>
        {{- end}}
      </ol>
      {{- range .T.GuideNotes}}
      <p class="para">{{.}}</p>
      {{- end}}

      <div class="guide-accordion" aria-label="{{.T.GuideTabsAria}}">

        <details class="guide-item" data-guide="ps5" open>
          <summary class="guide-summary"><i class="ico ico-gamepad" aria-hidden="true"></i>{{.T.TabPs}}</summary>
          <div class="panel">
            <div class="panel-title">{{.T.PsTitle}}</div>
            <ol class="steps">
              {{- range .T.PsSteps}}
              <li>{{.}}</li>
              {{- end}}
            </ol>
            {{if .ServerDNS}}<div class="snippet">Primary DNS: <b>{{.ServerDNS}}</b><br>{{.T.SingleDNSShort}}</div>{{else}}<div class="snippet">{{.T.EndpointsNotReady}}</div>{{end}}
          </div>
        </details>

        <details class="guide-item" data-guide="xbox">
          <summary class="guide-summary"><i class="ico ico-gamepad" aria-hidden="true"></i>{{.T.TabXbox}}</summary>
          <div class="panel">
            <div class="panel-title">{{.T.XboxTitle}}</div>
            <ol class="steps">
              {{- range .T.XboxSteps}}
              <li>{{.}}</li>
              {{- end}}
            </ol>
            {{if .ServerDNS}}<div class="snippet">Primary DNS: <b>{{.ServerDNS}}</b><br>{{.T.SingleDNSShort}}</div>{{else}}<div class="snippet">{{.T.EndpointsNotReady}}</div>{{end}}
          </div>
        </details>

        <details class="guide-item" data-guide="switch">
          <summary class="guide-summary"><i class="ico ico-gamepad" aria-hidden="true"></i>{{.T.TabSwitch}}</summary>
          <div class="panel">
            <div class="panel-title">{{.T.SwitchTitle}}</div>
            <ol class="steps">
              {{- range .T.SwitchSteps}}
              <li>{{.}}</li>
              {{- end}}
            </ol>
            {{if .ServerDNS}}<div class="snippet">Primary DNS: <b>{{.ServerDNS}}</b><br>{{.T.SingleDNSShort}}</div>{{else}}<div class="snippet">{{.T.EndpointsNotReady}}</div>{{end}}
          </div>
        </details>

        <details class="guide-item" data-guide="windows">
          <summary class="guide-summary"><i class="ico ico-monitor" aria-hidden="true"></i>{{.T.TabWindows}}</summary>
          <div class="panel">
            <div class="panel-title">{{.T.WinTitle}}</div>
            <ol class="steps">
              {{- range .T.WinSteps}}
              <li>{{.}}</li>
              {{- end}}
            </ol>
            {{if .ServerDNS}}<div class="snippet">Preferred DNS: <b>{{.ServerDNS}}</b><br>{{.T.SingleDNSShort}}</div>{{else}}<div class="snippet">{{.T.EndpointsNotReady}}</div>{{end}}
          </div>
        </details>

        <details class="guide-item" data-guide="apple">
          <summary class="guide-summary"><i class="ico ico-command" aria-hidden="true"></i>{{.T.TabApple}}</summary>
          <div class="panel">
            <div class="panel-title">{{.T.AppleTitle}}</div>
            <p class="para">{{.T.ApplePhone}}</p>
            <p class="para">{{.T.AppleMac}}</p>
            {{if .ServerDNS}}<div class="snippet">DNS: <b>{{.ServerDNS}}</b></div>{{else}}<div class="snippet">{{.T.EndpointsNotReady}}</div>{{end}}
          </div>
        </details>

        <details class="guide-item" data-guide="android">
          <summary class="guide-summary"><i class="ico ico-smartphone" aria-hidden="true"></i>{{.T.TabAndroid}}</summary>
          <div class="panel">
            <div class="panel-title">{{.T.AndroidTitle}}</div>
            <div class="panel-title">{{.T.AndroidMobileTitle}}</div>
            <ol class="steps">
              {{- range .T.AndroidMobileSteps}}
              <li>{{.}}</li>
              {{- end}}
            </ol>
            {{- if .HasDomain}}
            <div class="snippet">{{.T.LabelPrivateDNSHost}}: <b>{{.ServerHost}}</b></div>
            {{- else}}
            <div class="snippet">{{.T.AndroidNoDomain}} ({{.CertStatusLabel}})</div>
            {{- end}}
            <div class="panel-title">{{.T.AndroidWifiTitle}}</div>
            <ol class="steps">
              {{- range .T.AndroidWifiSteps}}
              <li>{{.}}</li>
              {{- end}}
            </ol>
            {{if .ServerDNS}}<div class="snippet">DNS 1: <b>{{.ServerDNS}}</b><br>{{.T.SingleDNSShort}}</div>{{else}}<div class="snippet">{{.T.EndpointsNotReady}}</div>{{end}}
            <p class="para">{{.T.AndroidChangerNote}}</p>
            <p class="para">{{.T.AndroidLeakNote}}</p>
          </div>
        </details>

        <details class="guide-item" data-guide="router">
          <summary class="guide-summary"><i class="ico ico-wifi" aria-hidden="true"></i>{{.T.TabRouter}}</summary>
          <div class="panel">
            <div class="panel-title">{{.T.RouterTitle}}</div>
            <ol class="steps">
              {{- range .T.RouterSteps}}
              <li>{{.}}</li>
              {{- end}}
            </ol>
            {{if .ServerDNS}}<div class="snippet">Primary DNS: <b>{{.ServerDNS}}</b><br>{{.T.SingleDNSShort}}</div>{{else}}<div class="snippet">{{.T.EndpointsNotReady}}</div>{{end}}
          </div>
        </details>

        <details class="guide-item" data-guide="help">
          <summary class="guide-summary"><i class="ico ico-info" aria-hidden="true"></i>{{.T.TabHelp}}</summary>
          <div class="panel">
            <ol class="steps">
              {{- range .T.HelpSteps}}
              <li>{{.}}</li>
              {{- end}}
            </ol>
          </div>
        </details>

      </div>
    </div>


    <!-- role="status" with aria-live="polite" so a screen reader announces "کپی شد"
         without stealing focus or interrupting what is being read. The element stays
         in the DOM empty; /js/portal.js fills it and toggles .is-shown.

         It also carries the four messages the script shows. Putting them here rather
         than in portal.js keeps one spelling of each string per language and keeps the
         script free of Persian literals it would have to pick between at runtime. -->
    <div class="toast" id="toast" role="status" aria-live="polite"
         data-msg-copied="{{.T.MsgCopied}}"
         data-msg-copy-fail="{{.T.MsgCopyFail}}"
         data-msg-register-ok="{{.T.MsgRegisterOK}}"
         data-msg-register-replaced="{{.T.MsgRegisterReplaced}}"
         data-msg-register-already="{{.T.MsgRegisterAlready}}"
         data-msg-register-fail="{{.T.MsgRegisterFail}}"
         data-msg-register-denied="{{.T.MsgRegisterDenied}}"
         {{- if not .IPRegisterNoPassword}}
         data-msg-reason-secret="{{.T.MsgRegisterDenied}}"
         {{- end}}
         data-msg-reason-invalid="{{.T.MsgRegisterFail}}"
         data-msg-reason-suspended="{{.T.MsgRegisterSuspended}}"
         data-msg-reason-expired="{{.T.MsgRegisterExpired}}"
         data-msg-reason-quota="{{.T.MsgRegisterQuota}}"
         data-msg-reason-conflict="{{.T.MsgRegisterConflict}}"
         {{- if not .IPRegisterNoPassword}}
         data-msg-secret-empty="{{.T.MsgSecretEmpty}}"
         data-msg-reason-secret-empty="{{.T.MsgSecretEmpty}}"
         data-msg-reason-secret-not-issued="{{.T.MsgSecretNotIssued}}"
         {{- end}}></div>


    <div class="footer">
      {{.Title}}
    </div>

  </div>

  <!-- Last element in <body>, so the document is already parsed and the script needs
       no DOMContentLoaded wrapper. 'self' under the CSP, ETagged and gzipped by
       static.go, and cached across visits instead of re-sent inside every page. -->
  <script src="/js/portal.js"></script>
</body>
</html>`

// dohPortForDisplay / dotPortForDisplay resolve the transport ports the portal
// advertises, falling back to the RFC-documented defaults when the DNS config
// is absent (a test harness).
func dohPortForDisplay(cfg *database.DNSSettings) int {
	if cfg == nil || cfg.DoHPort == 0 {
		return 8443
	}
	return cfg.DoHPort
}

func dotPortForDisplay(cfg *database.DNSSettings) int {
	if cfg == nil || cfg.DoTPort == 0 {
		return 853
	}
	return cfg.DoTPort
}
