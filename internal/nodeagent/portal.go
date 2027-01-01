package nodeagent

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// The subscription portal on the node itself, as far as the current
// architecture allows: the same /sub/<token> and POST /ip/<token>
// (token + register secret) contract as the customer panel, served
//
//   - on plain HTTP 80 when the Host is the gateway/tenant domain
//     (the shared SNI entry point routes that name locally instead of
//     relaying it), and
//   - on the DoH HTTPS listener (8443) when a certificate is configured.
//
// There is no TLS termination on 443 for the tenant domain in this MVP
// (that needs a publicly trusted per-tenant certificate), so the
// canonical subscription link should be hosted by the central/customer
// panel over HTTPS and this surface is the node's local equivalent.
// Token + secret only exist here when the central config syncs them.

type portalHandler struct {
	agent *Agent
}

// portal returns the subscription-portal handler. The failure tracker
// lives on the Agent, not the handler: the DoH listener builds a fresh
// handler per request, and a per-handler limiter there would reset on
// every attempt and limit nothing.
func (a *Agent) portal() http.Handler {
	return &portalHandler{agent: a}
}

// portalClientIP is the immediate peer. Forwarding headers are never
// trusted on the node: there is no declared-proxy concept here, and the
// address is both the rate-limit key and the default bind target.
func portalClientIP(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ip == "" {
		ip = r.RemoteAddr
	}
	return ip
}

func writeNodePortalRateLimited(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Retry-After", fmt.Sprintf("%d", int(service.PortalFailureWindow/time.Second)))
	w.WriteHeader(http.StatusTooManyRequests)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": "too many attempts", "reason": "rate_limited"})
}

// tenantForToken finds the tenant owning a subscription token. The
// same token string arriving from two panels is ambiguous by
// construction: it refuses rather than serving one customer's
// subscription (or registering an IP) under the other's tenant.
func (a *Agent) tenantForToken(token string) (*tenantRuntime, *database.Client, error) {
	table := a.table.Load()
	if table == nil || token == "" {
		return nil, nil, database.ErrClientNotFound
	}
	var found *tenantRuntime
	var foundClient *database.Client
	var foundErr error
	for _, id := range table.order {
		t := table.tenants[id]
		if client, err := t.clients.LookupByToken(token); err == nil || errors.Is(err, database.ErrClientExpired) {
			if found != nil {
				return nil, nil, database.ErrClientNotFound
			}
			found, foundClient, foundErr = t, client, err
		}
	}
	if found == nil {
		return nil, nil, database.ErrClientNotFound
	}
	return found, foundClient, foundErr
}

func (p *portalHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch {
	case strings.HasPrefix(r.URL.Path, "/sub/"):
		p.serveSubscription(w, r, strings.TrimPrefix(r.URL.Path, "/sub/"))
	case strings.HasPrefix(r.URL.Path, "/api/sub/"):
		p.serveSubscriptionJSON(w, r, strings.TrimPrefix(r.URL.Path, "/api/sub/"))
	case strings.HasPrefix(r.URL.Path, "/ip/"):
		p.serveRegisterIP(w, r, strings.TrimPrefix(r.URL.Path, "/ip/"))
	default:
		http.NotFound(w, r)
	}
}

// ipRegisterNoPassword reads the panel master's opt-in from
// this tenant's applied snapshot (heartbeat config).
func (t *tenantRuntime) ipRegisterNoPassword() bool {
	return t.loadState().remote.IPRegisterNoPassword
}

func (p *portalHandler) subscriptionView(tenant *tenantRuntime, client *database.Client) map[string]any {
	used := tenant.clients.TrafficUsed(client)
	profilePlan := client.ProfilePlan
	if n := matcher.NormalizePlan(profilePlan); n != "" {
		profilePlan = n // legacy social/combined display as gaming
	}
	dnsIP := tenant.currentHandler().PublicIP()
	if dnsIP == "" {
		dnsIP = p.agent.cfg.PublicIP
	}
	view := map[string]any{
		"name":                    client.Name,
		"tenant_id":               tenant.originalID(),
		"domain":                  tenant.status().Domain,
		"dns_ip":                  dnsIP,
		"profile_plan":            profilePlan,
		"enabled":                 client.Enabled && tenant.accepting(),
		"allowed_ips":             client.AllowedIPs,
		"traffic_used_bytes":      used,
		"traffic_limit_gb":        client.TrafficLimitGB,
		"quota_exceeded":          tenant.clients.QuotaExceeded(client),
		"ip_register_no_password": tenant.ipRegisterNoPassword(),
	}
	if !client.ExpiresAt.IsZero() {
		view["expires_at"] = client.ExpiresAt.Unix()
	}
	if d := tenant.status().Domain; d != "" {
		view["dot_hostname"] = d
		view["subscription_path"] = "/sub/" + client.Token
	}
	return view
}

func (p *portalHandler) serveSubscriptionJSON(w http.ResponseWriter, r *http.Request, token string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clientIP := portalClientIP(r)
	if p.agent.portalAttempts().Blocked(clientIP, token, service.PortalScopeRead) {
		writeNodePortalRateLimited(w)
		return
	}
	tenant, client, err := p.agent.tenantForToken(token)
	w.Header().Set("Content-Type", "application/json")
	if err != nil && !errors.Is(err, database.ErrClientExpired) {
		p.agent.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRead)
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid subscription link"})
		return
	}
	if err == nil {
		p.agent.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRead)
	}
	view := p.subscriptionView(tenant, client)
	if errors.Is(err, database.ErrClientExpired) {
		view["expired"] = true
	}
	_ = json.NewEncoder(w).Encode(view)
}

func (p *portalHandler) serveSubscription(w http.ResponseWriter, r *http.Request, token string) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		p.serveSubscriptionJSON(w, r, token)
		return
	}
	clientIP := portalClientIP(r)
	if p.agent.portalAttempts().Blocked(clientIP, token, service.PortalScopeRead) {
		w.Header().Set("Retry-After", fmt.Sprintf("%d", int(service.PortalFailureWindow/time.Second)))
		http.Error(w, "too many attempts", http.StatusTooManyRequests)
		return
	}
	tenant, client, err := p.agent.tenantForToken(token)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err != nil && !errors.Is(err, database.ErrClientExpired) {
		p.agent.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRead)
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprint(w, "<!doctype html><html lang=\"fa\" dir=\"rtl\"><meta charset=\"utf-8\"><title>اشتراک</title><body style=\"font-family:sans-serif;background:#0b0b10;color:#eee;padding:2rem\"><h1>لینک اشتراک معتبر نیست</h1></body></html>")
		return
	}
	if err == nil {
		p.agent.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRead)
	}
	view := p.subscriptionView(tenant, client)
	expires := "—"
	if ts, ok := view["expires_at"].(int64); ok {
		expires = time.Unix(ts, 0).Format("2006-01-02")
	}
	noPassword := tenant.ipRegisterNoPassword()
	registerForm := ""
	if noPassword {
		// No secret field, label, hint or request text at all.
		registerForm = `<h2>ثبت آی‌پی</h2>
<p><label>IP دستی (اختیاری) — فقط وقتی دستگاه بازی IP دیگری دارد<br><input id="manual-ip" dir="ltr" autocomplete="off" inputmode="decimal" placeholder="IP دستی (اختیاری)"></label></p>
<p><button type="button" id="register-btn">ثبت آی‌پی من</button></p>
<p id="register-status" role="status"></p>
<script>
document.getElementById('register-btn').onclick=function(){
 var ip=document.getElementById('manual-ip').value.trim();
 var st=document.getElementById('register-status');
 fetch(location.pathname.replace('/sub/','/ip/'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({ip:ip})})
 .then(function(r){return r.json().catch(function(){return{}}).then(function(d){st.textContent=r.ok?'آی‌پی با موفقیت ثبت شد.':(d.error||'ثبت آی‌پی انجام نشد.');});})
 .catch(function(){st.textContent='ثبت آی‌پی انجام نشد؛ اینترنت‌تان را بررسی و دوباره تلاش کنید.';});
};
</script>`
	} else {
		registerForm = `<h2>ثبت آی‌پی</h2>
<p><label>رمز ثبت (Registration Secret):<br><input type="password" id="register-secret" dir="ltr" autocomplete="off" placeholder="رمز ثبت خود را اینجا وارد کنید"></label></p>
<p><label>IP دستی (اختیاری) — فقط وقتی دستگاه بازی IP دیگری دارد<br><input id="manual-ip" dir="ltr" autocomplete="off" inputmode="decimal" placeholder="IP دستی (اختیاری)"></label></p>
<p><button type="button" id="register-btn">ثبت آی‌پی من</button></p>
<p id="register-status" role="status"></p>
<script>
document.getElementById('register-btn').onclick=function(){
 var secret=document.getElementById('register-secret').value.trim();
 var ip=document.getElementById('manual-ip').value.trim();
 var st=document.getElementById('register-status');
 if(!secret){st.textContent='رمز ثبت را وارد کنید؛ رمز روی کارت تحویل اشتراک کنار لینک است.';return;}
 fetch(location.pathname.replace('/sub/','/ip/'),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({secret:secret,ip:ip})})
 .then(function(r){return r.json().catch(function(){return{}}).then(function(d){st.textContent=r.ok?'آی‌پی با موفقیت ثبت شد.':(d.error||'ثبت آی‌پی انجام نشد.');});})
 .catch(function(){st.textContent='ثبت آی‌پی انجام نشد؛ اینترنت‌تان را بررسی و دوباره تلاش کنید.';});
};
</script>`
	}
	fmt.Fprintf(w, `<!doctype html><html lang="fa" dir="rtl"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>اشتراک %s</title><body style="font-family:sans-serif;background:#0b0b10;color:#eee;padding:2rem;line-height:2">
<h1>%s</h1>
<p>DNS: <b dir="ltr">%s</b></p>
<p>پلن: %s</p>
<p>انقضا: %s</p>
<p>مصرف: %d بایت</p>
%s
</body></html>`,
		html.EscapeString(client.Name), html.EscapeString(client.Name),
		html.EscapeString(fmt.Sprint(view["dns_ip"])), html.EscapeString(fmt.Sprint(view["profile_plan"])),
		expires, view["traffic_used_bytes"], registerForm)
}

// serveRegisterIP is the subscriber's one write, mirroring the panel:
// token in the path, register secret in the JSON body (unless the
// tenant's panel turned on no-password registration), optional
// explicit IP (default: the caller's own address). Wrong token and
// wrong secret are indistinguishable.
func (p *portalHandler) serveRegisterIP(w http.ResponseWriter, r *http.Request, token string) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		msg := "POST to register your IP"
		if tenant, _, err := p.agent.tenantForToken(token); err == nil && !tenant.ipRegisterNoPassword() {
			msg = "POST with your registration secret"
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "reason": "method"})
		return
	}
	clientIP := portalClientIP(r)
	if p.agent.portalAttempts().Blocked(clientIP, token, service.PortalScopeRegister) {
		writeNodePortalRateLimited(w)
		return
	}
	var req struct {
		Secret string `json:"secret"`
		IP     string `json:"ip"`
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "body must be JSON", "reason": "invalid"})
		return
	}
	tenant, lookupClient, lookupErr := p.agent.tenantForToken(token)
	if lookupErr != nil && !errors.Is(lookupErr, database.ErrClientExpired) {
		p.agent.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRegister)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "لینک اشتراک معتبر نیست. / Invalid subscription link.", "reason": "invalid_token"})
		return
	}
	noPassword := tenant.ipRegisterNoPassword()
	if !tenant.accepting() {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "This service is disabled. Contact your provider.", "reason": "disabled"})
		return
	}
	bindIP := strings.TrimSpace(req.IP)
	if bindIP == "" {
		bindIP = clientIP
	}
	// Gateway-wide duplicate check (round 6), serialised across
	// tenants. Each tenant's RegisterIP only sees its own database,
	// so an explicit address already bound under ANOTHER tenant
	// used to bind here too — gateway routing then saw the address
	// under two tenants, called it ambiguous and cut the victim
	// off. The server panel refuses this with 409 (its single DB
	// sees every account); the node now does the same across its
	// tenants. Explicit addresses stay allowed (gaming device
	// behind a different NAT, same as the panel) — only a live
	// binding elsewhere conflicts. The check runs only after the
	// credential is proven (no-password mode, or the secret
	// matches the looked-up record), so a wrong secret still
	// gets the indistinguishable auth failure from RegisterIP
	// (which re-verifies the secret inside its transaction).
	p.agent.portalRegisterMu.Lock()
	defer p.agent.portalRegisterMu.Unlock()
	credentialProven := noPassword || (lookupClient != nil && lookupClient.RegisterSecret != "" &&
		subtle.ConstantTimeCompare([]byte(lookupClient.RegisterSecret), []byte(strings.TrimSpace(req.Secret))) == 1)
	if credentialProven {
		if canonical, nerr := service.NormalizeAllowedIP(bindIP); nerr == nil && canonical != "" {
			if table := p.agent.table.Load(); table != nil {
				for _, id := range table.order {
					other := table.tenants[id]
					if other == nil {
						continue
					}
					exclude := ""
					if other == tenant {
						exclude = lookupClient.ID
					}
					if other.clients.IPOwnerLive(canonical, exclude) {
						p.agent.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRegister)
						w.WriteHeader(http.StatusConflict)
						_ = json.NewEncoder(w).Encode(map[string]string{"error": "This IP address is already registered to another subscription. Contact your provider.", "reason": "conflict"})
						return
					}
				}
			}
		}
	}
	// Round 82: serialise the bind itself against
	// syncClients, and record the pending registration
	// under the same lock, so a snapshot apply can neither
	// overwrite this bind with a batch built before it nor
	// slip between the bind and its pending record.
	unlockRegistration := tenant.beginPortalIPRegistration()
	var client *database.Client
	var already bool
	var err error
	if noPassword {
		client, already, err = tenant.clients.RegisterIPWithoutSecret(token, bindIP)
	} else {
		client, already, err = tenant.clients.RegisterIP(token, req.Secret, bindIP)
	}
	if err != nil {
		if errors.Is(err, database.ErrClientNotFound) {
			p.agent.portalAttempts().RecordFailure(clientIP, token, service.PortalScopeRegister)
		} else {
			// Refused after the secret checked out: credential proven.
			p.agent.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRegister)
		}
		status, reason, msg := http.StatusBadRequest, "invalid", err.Error()
		switch {
		case errors.Is(err, database.ErrClientNotFound):
			status, reason, msg = http.StatusUnauthorized, "secret", "Invalid subscription token or registration secret"
			if noPassword {
				reason, msg = "invalid_token", "لینک اشتراک معتبر نیست. / Invalid subscription link."
			}
		case errors.Is(err, database.ErrClientSuspended):
			status, reason, msg = http.StatusForbidden, "suspended", "This subscription has been suspended. Contact your provider."
		case errors.Is(err, database.ErrClientExpired):
			status, reason, msg = http.StatusForbidden, "expired", "This subscription has expired."
		case errors.Is(err, database.ErrQuotaExceeded):
			status, reason, msg = http.StatusForbidden, "quota", "This subscription's traffic allowance is exhausted."
		case errors.Is(err, database.ErrDuplicateIPConflict):
			status, reason, msg = http.StatusConflict, "conflict", "This IP address is already registered to another subscription. Contact your provider."
		}
		unlockRegistration()
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "reason": reason})
		return
	}
	p.agent.portalAttempts().RecordSuccess(clientIP, token, service.PortalScopeRegister)
	// Round 83: answer with the canonical bound address, not
	// the raw input form ("1.2.3.4:53", "[1.2.3.4]") the
	// subscriber pasted — the stored binding is canonical
	// and the portal must echo what was actually bound.
	if canonical, nerr := service.NormalizeAllowedIP(bindIP); nerr == nil && canonical != "" {
		bindIP = canonical
	}
	tenant.noteRegisteredIPLocked(client)
	unlockRegistration()
	// The routing IP index must learn the new binding now,
	// not at the next config apply (round 12).
	p.agent.refreshRoutingTable()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":                 true,
		"already_bound":           already,
		"bound_ip":                bindIP,
		"detected_ip":             clientIP,
		"dns_ip":                  tenant.currentHandler().PublicIP(),
		"traffic_used_bytes":      tenant.clients.TrafficUsed(client),
		"traffic_limit_gb":        client.TrafficLimitGB,
		"ip_register_no_password": noPassword,
	})
}
