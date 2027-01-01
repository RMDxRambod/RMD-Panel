package web

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/auth"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
)

// The v2.1 authentication surface: TOTP enrollment and LDAP directory
// settings (Phase 6), plus the shared checks every credential-changing
// endpoint runs when two-factor is in force.
//
// Two rules this file enforces everywhere:
//
//  1. Second factor for second-factor changes. Every endpoint here — and the
//     password-change and API-key endpoints — re-asks for the current password,
//     and when TOTP is enabled also for a current one-time code. An attacker
//     holding a stolen session token can therefore look, but not touch.
//  2. One failure string. The local login, the LDAP login, and the TOTP check
//     all answer "Invalid credentials". A different message per path would be
//     an oracle telling a prober which paths exist.

// SetAuthSettings attaches the auth record (test harness convenience; main
// wires it after construction, like SetSubscriptionSettings).
func (ws *WebServer) SetAuthSettings(a *database.AuthSettings) {
	ws.authSettings = a
}

// SetLDAPAuthenticator swaps the directory client (tests inject a fake).
func (ws *WebServer) SetLDAPAuthenticator(a auth.LDAPAuthenticator) {
	ws.ldapAuth = a
}

// totpReplayGuard makes a validated TOTP code single-use across every gated
// endpoint. Without it one observed code authorised any number of concurrent
// calls in its 90-second window — login, unlock and key rotation included.
// The key is the code itself and the entry lives 90 seconds (the ±1-step
// validity the RFC allows), swept opportunistically on insert.
type totpReplayGuard struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func newTOTPReplayGuard() *totpReplayGuard {
	return &totpReplayGuard{seen: map[string]time.Time{}}
}

// spendFor is spend keyed per account, so two admins whose
// authenticators show the same digits do not burn each other.
func (g *totpReplayGuard) spendFor(username, code string) bool {
	return g.spend(username + ":" + code)
}

// spend reports whether this code has not been used yet, and records it.
func (g *totpReplayGuard) spend(code string) bool {
	if g == nil || code == "" {
		return true
	}
	now := time.Now()
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, until := range g.seen {
		if until.Before(now) {
			delete(g.seen, k)
		}
	}
	if _, ok := g.seen[code]; ok {
		return false
	}
	g.seen[code] = now.Add(90 * time.Second)
	return true
}

// spendTOTP is the single spend path (round 6): the in-memory
// guard plus a durable record, so a restart inside a code's
// validity window cannot make a spent code usable again. Only
// sha256(username:code) is stored, with a 120s expiry covering the
// ±1-step window. With a database present a failed durable write
// fails closed; without one (test harnesses) memory alone decides.
func (ws *WebServer) spendTOTP(username, code string) bool {
	if ws.totpReplay == nil {
		ws.totpReplay = newTOTPReplayGuard()
	}
	if !ws.totpReplay.spendFor(username, code) {
		return false
	}
	if ws.db == nil {
		return true
	}
	sum := sha256.Sum256([]byte(username + ":" + code))
	key := hex.EncodeToString(sum[:])
	now := time.Now().Unix()
	ws.totpSpendMu.Lock()
	defer ws.totpSpendMu.Unlock()
	spent := map[string]int64{}
	if err := ws.db.GetSetting("totp_spent_codes", &spent); err != nil {
		log.Printf("[Auth] TOTP spent-code load failed: %v", err)
		return false
	}
	for k, exp := range spent {
		if exp <= now {
			delete(spent, k)
		}
	}
	if _, ok := spent[key]; ok {
		return false
	}
	// Cap: evict earliest-expiring so the record cannot grow (or
	// be grown) without bound; live codes are 120s at most.
	for len(spent) >= 4096 {
		var victim string
		var victimExp int64
		for k, exp := range spent {
			if victim == "" || exp < victimExp {
				victim, victimExp = k, exp
			}
		}
		delete(spent, victim)
	}
	spent[key] = now + 120
	if err := ws.db.SetSetting("totp_spent_codes", spent); err != nil {
		log.Printf("[Auth] TOTP spent-code save failed: %v", err)
		return false
	}
	return true
}

// totpGate enforces the second factor on an already-authenticated,
// credential-changing endpoint. When two-factor is in force the request body
// must carry a current, not-yet-spent one-time code; without or with a wrong
// one the request is answered 401 and false comes back. When 2FA is off it is
// a no-op, so a pre-enrollment deployment keeps working unchanged.
func (ws *WebServer) totpGate(w http.ResponseWriter, r *http.Request, code string) bool {
	if !ws.authSettings.TOTPEnabledNow() {
		return true
	}
	// Guessing a 6-digit code must be rate-limited exactly like
	// guessing the password: same tracker, per address+account.
	identity := ws.sessionIdentity(r)
	key := reauthAttemptKey(r, identity.Username)
	tracker := ws.reauthTracker()
	if tracker.IsBlocked(key) {
		httpx.WriteJSONError(w, http.StatusTooManyRequests, "Too many failed attempts; try again later")
		return false
	}
	code = strings.TrimSpace(code)
	if !auth.ValidateTOTP(ws.authSettings.GetTOTPSecret(), code) || !ws.spendTOTP(identity.Username, code) {
		if code != "" {
			tracker.RecordFailure(key)
		}
		httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
		return false
	}
	tracker.RecordSuccess(key)
	return true
}

// identityTOTPGate is totpGate against the CALLER's own
// factor (round 80): the primary's panel TOTP for the
// primary (including the master-key TUI caller, which has
// no session and resolves to the primary), the additional
// admin's own TOTP for an additional admin. Unlock used
// totpGate, so an extra admin who enrolled their own 2FA
// could unlock with no code at all when the primary had
// none, and their own code was refused when the primary
// had one. Primary-credential surfaces (primary password
// change, LDAP) keep totpGate: there the factor protects
// the primary credential itself.
func (ws *WebServer) identityTOTPGate(w http.ResponseWriter, r *http.Request, code string) bool {
	identity := ws.sessionIdentity(r)
	secret, enabled := "", false
	if identity.Primary {
		secret = ws.authSettings.GetTOTPSecret()
		enabled = ws.authSettings.TOTPEnabledNow()
	} else {
		secret, enabled = ws.panelAdminTOTP(identity.Username)
	}
	if !enabled {
		return true
	}
	key := reauthAttemptKey(r, identity.Username)
	tracker := ws.reauthTracker()
	if tracker.IsBlocked(key) {
		httpx.WriteJSONError(w, http.StatusTooManyRequests, "Too many failed attempts; try again later")
		return false
	}
	code = strings.TrimSpace(code)
	if !auth.ValidateTOTP(secret, code) || !ws.spendTOTP(identity.Username, code) {
		if code != "" {
			tracker.RecordFailure(key)
		}
		httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
		return false
	}
	tracker.RecordSuccess(key)
	return true
}

// totpGateQuiet is totpGate without writing a response (callers
// with their own envelope, e.g. the public API).
func (ws *WebServer) totpGateQuiet(code string) bool {
	if !ws.authSettings.TOTPEnabledNow() {
		return true
	}
	code = strings.TrimSpace(code)
	return auth.ValidateTOTP(ws.authSettings.GetTOTPSecret(), code) && ws.spendTOTP(ws.primaryUsername(), code)
}

// mapGetter adapts a decoded JSON map.
type mapGetter map[string]any

func (m mapGetter) Get(key string) string {
	if v, ok := m[key]; ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// decodeBodyMap decodes a JSON object into a mapGetter, bounded like every
// other body in the package.
func decodeBodyMap(w http.ResponseWriter, r *http.Request) (mapGetter, bool) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var m map[string]any
	if err := json.NewDecoder(r.Body).Decode(&m); err != nil || m == nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request format")
		return nil, false
	}
	return mapGetter(m), true
}

// primaryPasswordReauth verifies the primary admin's current
// password under the shared reauth tracker (round 15): block check
// BEFORE the KDF, a wrong non-empty guess spends budget, and the
// caller clears the budget only after every factor it demands has
// passed (recordReauthSuccess). submittedUser is the username the
// 2FA endpoints carry in the body; "" (LDAP) verifies the primary
// password alone. The tracker key is the session identity, exactly
// like requireSensitiveReauth/totpGate, so guesses accumulate
// across surfaces instead of resetting per endpoint.
func (ws *WebServer) primaryPasswordReauth(w http.ResponseWriter, r *http.Request, submittedUser, password string, failStatus int, failMsg string) bool {
	identity := ws.sessionIdentity(r)
	if ws.reauthBlocked(w, r, identity.Username) {
		return false
	}
	ok := false
	if submittedUser != "" {
		ok, _ = ws.verifyAdminPassword(submittedUser, password)
	} else {
		ok = ws.reauthCurrentPassword(password)
	}
	if !ok {
		ws.recordReauthFailure(r, identity.Username, password)
		httpx.WriteJSONError(w, failStatus, failMsg)
		return false
	}
	return true
}

// handleAuth2FASetup opens a TOTP enrollment. Requires the current password;
// when 2FA is already active it refuses — disabling first is the deliberate
// downgrade step. The response carries the secret and the otpauth URI exactly
// once; the snapshot channel never repeats it.
func (ws *WebServer) handleAuth2FASetup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	body, ok := decodeBodyMap(w, r)
	if !ok {
		return
	}
	if !ws.primaryPasswordReauth(w, r, body.Get("username"), body.Get("current_password"),
		http.StatusUnauthorized, "Invalid credentials") {
		return
	}

	ws.recordReauthSuccess(r, ws.sessionIdentity(r).Username)
	secret := auth.GenerateTOTPSecret()
	if err := ws.authSettings.SetTOTPPending(secret, func(a *database.AuthSettings) error {
		return ws.db.SetSetting("auth", a)
	}); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	adminUser, _, _ := ws.settings.AdminCredentials()
	if adminUser == "" {
		adminUser = "admin"
	}
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":     true,
		"secret":      secret,
		"otpauth_uri": auth.OTPAuthURI("WhitePrivateDns", adminUser, secret),
	})
}

// handleAuth2FAEnable confirms an open enrollment: the code the phone is now
// showing must validate against the pending secret. On success the secret is
// promoted and every session dies — the operator re-logs in, now answering the
// authenticator prompt.
func (ws *WebServer) handleAuth2FAEnable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	body, ok := decodeBodyMap(w, r)
	if !ok {
		return
	}
	if !ws.primaryPasswordReauth(w, r, body.Get("username"), body.Get("current_password"),
		http.StatusUnauthorized, "Invalid credentials") {
		return
	}

	// A validated code is spent before it can be replayed on any
	// other gated endpoint (login included) in its validity window.
	code := strings.TrimSpace(body.Get("code"))
	pending := ws.authSettings.GetPendingSecret()
	if pending != "" &&
		auth.ValidateTOTP(pending, code) && !ws.spendTOTP(ws.primaryUsername(), code) {
		// A replayed code is a failed guess, not a free retry.
		ws.recordReauthFailure(r, ws.sessionIdentity(r).Username, code)
		httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}
	confirmed, err := ws.authSettings.ConfirmTOTP(
		code,
		time.Now().UTC().Format(time.RFC3339),
		auth.ValidateTOTP,
		func(a *database.AuthSettings) error { return ws.db.SetSetting("auth", a) },
	)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !confirmed {
		// The enrollment stays open; nothing changed. The shared string keeps
		// wrong codes indistinguishable from wrong passwords. A wrong
		// code against an open enrollment spends reauth budget
		// (round 15); no pending enrollment is not a guess.
		if pending != "" {
			ws.recordReauthFailure(r, ws.sessionIdentity(r).Username, code)
		}
		httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}
	ws.recordReauthSuccess(r, ws.sessionIdentity(r).Username)

	if ws.sessions != nil {
		ws.sessions.DeleteAll()
	}
	log.Printf("[Web] Two-factor authentication enabled; all sessions invalidated")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
}

// handleAuth2FADisable turns 2FA off. It demands both factors one last time:
// the current password and a current code. Sessions die with it, per the plan.
func (ws *WebServer) handleAuth2FADisable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	body, ok := decodeBodyMap(w, r)
	if !ok {
		return
	}
	if !ws.primaryPasswordReauth(w, r, body.Get("username"), body.Get("current_password"),
		http.StatusUnauthorized, "Invalid credentials") {
		return
	}
	if ws.authSettings.TOTPEnabledNow() {
		code := strings.TrimSpace(body.Get("code"))
		if code == "" || !auth.ValidateTOTP(ws.authSettings.GetTOTPSecret(), code) ||
			!ws.spendTOTP(ws.primaryUsername(), code) {
			ws.recordReauthFailure(r, ws.sessionIdentity(r).Username, code)
			httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
			return
		}
		ws.recordReauthSuccess(r, ws.sessionIdentity(r).Username)
	} else {
		ws.recordReauthSuccess(r, ws.sessionIdentity(r).Username)
		// Disabling when nothing is enabled is a no-op success, not an error:
		// the UI and the server agree without a second round trip.
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
		return
	}

	if err := ws.authSettings.DisableTOTP(func(a *database.AuthSettings) error {
		return ws.db.SetSetting("auth", a)
	}); err != nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the auth settings")
		return
	}
	if ws.sessions != nil {
		ws.sessions.DeleteAll()
	}
	log.Printf("[Web] Two-factor authentication disabled; all sessions invalidated")
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
}

// handleAuth2FAStatus is the read-only view the settings panel renders. It
// carries no secrets — that is enforced by the snapshot type itself.
func (ws *WebServer) handleAuth2FAStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	snap := ws.authSettings.Snapshot()
	// Round 82: the snapshot also carries the LDAP directory
	// configuration (server URL, bind/base DN, user attribute,
	// login mode), but /api/auth/ldap is admin-only
	// (secretReadPath) while this status route is a plain GET
	// viewer/operator may read — so non-admins leaked the whole
	// directory layout here. They only need their TOTP state:
	// answer with the TOTP fields alone, LDAP fields absent
	// (not merely emptied).
	if ws.sessionIdentity(r).Role != roleAdmin {
		if snap.OTPAuthURI != "" && snap.OTPAuthURI != "present" {
			snap.OTPAuthURI = "present"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"totp_enabled":    snap.TOTPEnabled,
			"totp_configured": snap.TOTPConfigured,
			"totp_enrolling":  snap.TOTPEnrolling,
			"otpauth_uri":     snap.OTPAuthURI,
		})
		return
	}
	// The pending enrollment's otpauth URI embeds the shared secret, and this
	// endpoint is reachable with any live session — no password, no code. The
	// URI therefore never leaves the setup response, which IS password-gated:
	// status only says whether an enrollment is open ("present"), and the
	// operator who reloads the page mid-enrollment re-runs setup (a fresh
	// secret; the old pending one is discarded).
	if snap.OTPAuthURI != "" && snap.OTPAuthURI != "present" {
		snap.OTPAuthURI = "present"
	}
	_ = json.NewEncoder(w).Encode(snap)
}

// handleLDAPSettings reads and writes the directory configuration. GET answers
// the snapshot — which structurally cannot carry the bind password — and POST
// validates, saves, and answers the same masked snapshot.
func (ws *WebServer) handleLDAPSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(ws.authSettings.Snapshot())
		return
	case http.MethodPost:
	default:
		httpx.WriteMethodNotAllowed(w, "GET, POST")
		return
	}

	body, ok := decodeBodyMap(w, r)
	if !ok {
		return
	}

	// Credential re-auth first — the invariant this file states, and here it
	// matters most: the directory IS the login path, so repointing it from a
	// bare session would let a stolen token mint a durable admin login
	// against whatever server the request names. Password always, current
	// code when 2FA is in force.
	if !ws.primaryPasswordReauth(w, r, "", body.Get("current_password"),
		http.StatusForbidden, "Current password is incorrect") {
		return
	}
	if ws.authSettings.TOTPEnabledNow() {
		if !ws.totpGate(w, r, body.Get("code")) {
			return
		}
	} else {
		ws.recordReauthSuccess(r, ws.sessionIdentity(r).Username)
	}

	enabled := body.Get("enabled") == "true"
	str := func(key string) string { return strings.TrimSpace(body.Get(key)) }
	serverURL := str("ldap_server_url")
	mode := str("ldap_login_mode")

	// Validate the URL shape before anything persists. Only ldap:// and
	// ldaps:// are accepted: a bare host:port would silently dial cleartext
	// with no way for the operator to tell, which is exactly the failure the
	// plan calls out.
	if serverURL != "" && !strings.HasPrefix(serverURL, "ldap://") && !strings.HasPrefix(serverURL, "ldaps://") {
		httpx.WriteJSONError(w, http.StatusBadRequest, "the LDAP server URL must start with ldap:// or ldaps://")
		return
	}
	switch mode {
	case "local", "ldap", "both", "":
		mode = strings.TrimSpace(mode)
	default:
		httpx.WriteJSONError(w, http.StatusBadRequest, "login mode must be local, ldap, or both")
		return
	}

	// The bind password is only replaced when the request carries a new one:
	// the UI re-sends the form without it, and re-reading the field would
	// otherwise wipe the stored credential.
	bindPassword := body.Get("ldap_bind_password")
	if bindPassword == "" {
		bindPassword = ws.storedBindPassword()
	}

	if err := ws.authSettings.SetLDAP(
		enabled, serverURL, str("ldap_bind_dn"), bindPassword, str("ldap_base_dn"), str("ldap_user_attr"), mode,
		func(a *database.AuthSettings) error { return ws.db.SetSetting("auth", a) },
	); err != nil {
		log.Printf("[Web] Could not persist LDAP settings: %v", err)
		httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the LDAP settings")
		return
	}

	// Authentication-mode change: sessions die, per the plan.
	if ws.sessions != nil {
		ws.sessions.DeleteAll()
	}
	log.Printf("[Web] LDAP settings saved (enabled=%v mode=%s); sessions invalidated", enabled, mode)
	_ = json.NewEncoder(w).Encode(ws.authSettings.Snapshot())
}

// storedBindPassword reads the current bind password through a round-trip the
// type system cannot shortcut: it exists so a partial save (UI form without
// the password field) preserves the stored credential.
func (ws *WebServer) storedBindPassword() string {
	if cfg, ok := ws.authSettings.LDAPConfigNow(); ok {
		return cfg.BindPassword
	}
	// LDAP may be disabled but the bind password still stored.
	if ws.authSettings == nil {
		return ""
	}
	snap := ws.authSettings.Snapshot()
	_ = snap // the snapshot deliberately cannot carry it; read under the record
	return ws.authSettings.StoredBindPassword()
}
