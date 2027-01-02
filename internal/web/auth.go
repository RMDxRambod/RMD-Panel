// Authentication and credentials: what decides whether a request may reach a
// dashboard handler, and the two endpoints that change the credentials it checks
// against.
//
// One admin account, one master API key, and server-side sessions that a
// password change wipes. Every login runs the same KDF whether or not the
// username exists — an early return on an unknown name would turn response time
// into a username oracle — and the KDF runs behind a bounded gate so an
// unauthenticated flood cannot spend the CPU the resolver exists to use.
package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"log"
	"net/http"
	"runtime"
	"strings"
	"time"

	"whiteprivatedns/internal/auth"
	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/service"
)

// kdfConcurrency is how many password verifications may run at once: half the
// cores, at least one, never more than four. The remaining cores stay free for
// DNS, which is the reason the box exists. Login is not a throughput-sensitive
// path — one operator, a handful of attempts — so a small bound costs nothing
// real and denies an unauthenticated caller the whole CPU.
func kdfConcurrency() int {
	n := runtime.NumCPU() / 2
	if n < 1 {
		return 1
	}
	if n > 4 {
		return 4
	}
	return n
}

// acquireKDF takes a KDF slot with a bounded queue (round 6):
// the old bare channel send queued unboundedly, so a login flood
// piled up goroutines/connections behind the gate instead of
// being refused. ok=false means busy — callers answer 503, never
// a fake "invalid credentials". A hand-built WebServer with a nil
// gate gets one lazily instead of deadlocking on a nil channel.
func (ws *WebServer) acquireKDF(ctx context.Context) (release func(), ok bool) {
	ws.kdfGateMu.Lock()
	if ws.kdfGate == nil {
		ws.kdfGate = make(chan struct{}, kdfConcurrency())
	}
	gate := ws.kdfGate
	ws.kdfGateMu.Unlock()
	if ctx == nil {
		ctx = context.Background()
	}
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case gate <- struct{}{}:
		return func() { <-gate }, true
	case <-ctx.Done():
		return nil, false
	case <-timer.C:
		return nil, false
	}
}

// verifyAdminPassword compares a submitted credential pair against the stored
// admin record under the KDF gate. It reports whether the pair authenticates and
// whether the stored password is flagged as failing the current policy.
//
// Both comparisons are unconditional: returning early on an unknown username
// would make the response time reveal whether a name exists, and would skip the
// KDF, turning username enumeration into a timing oracle.
func (ws *WebServer) verifyAdminPassword(username, password string) (ok bool, weak bool) {
	ok, weak, _ = ws.verifyAdminPasswordCtx(context.Background(), username, password)
	return ok, weak
}

func (ws *WebServer) verifyAdminPasswordCtx(ctx context.Context, username, password string) (ok bool, weak bool, busy bool) {
	adminUser, adminPass, weak := ws.settings.AdminCredentials()

	if adminUser == "" {
		adminUser = "admin"
	}

	// Bound concurrent KDF work. The gate is only entered once the cheap checks
	// are done so a flood of malformed requests cannot occupy a slot.
	release, acquired := ws.acquireKDF(ctx)
	if !acquired {
		return false, weak, true
	}
	passMatch := crypto.VerifyPassword(adminPass, password)
	release()

	// Hash both names first: ConstantTimeCompare on raw strings
	// returns early on length mismatch, leaking the username
	// length through timing.
	userHash := sha256.Sum256([]byte(username))
	adminHash := sha256.Sum256([]byte(adminUser))
	userMatch := subtle.ConstantTimeCompare(userHash[:], adminHash[:]) == 1
	return userMatch && passMatch, weak, false
}

// reauthCurrentPassword re-authenticates the operator before a credential
// change lands. The KDF is bounded by the same gate as login, so a flood of
// forged re-auth attempts cannot spend the resolver's CPU either. Every
// endpoint that rotates a credential calls this first: a hijacked session
// token must be able to look, but never to touch.
func (ws *WebServer) reauthCurrentPassword(password string) bool {
	ok, _ := ws.reauthCurrentPasswordCtx(context.Background(), password)
	return ok
}

func (ws *WebServer) reauthCurrentPasswordCtx(ctx context.Context, password string) (bool, bool) {
	_, verifier, _ := ws.settings.AdminCredentials()
	release, acquired := ws.acquireKDF(ctx)
	if !acquired {
		return false, true
	}
	defer release()
	return crypto.VerifyPassword(verifier, password), false
}

// adminPasswordNeedsAttention reports whether the dashboard should keep nagging
// for a password change: either the stored password was flagged as weak when it
// was hashed, or it is still plaintext because a hash could not be written.
func (ws *WebServer) adminPasswordNeedsAttention() bool {
	_, verifier, weak := ws.settings.AdminCredentials()
	return weak || !crypto.IsPasswordHash(verifier)
}

func (ws *WebServer) reauthTracker() *service.LoginAttemptTracker {
	ws.reauthLimiterOnce.Do(func() {
		if ws.reauthLimiter == nil {
			ws.reauthLimiter = service.NewLoginAttemptTrackerWithLimit(10)
		}
	})
	return ws.reauthLimiter
}

// reauthAttemptKey is the one tracker key every re-authentication
// surface shares (round 15): password and TOTP guesses against the
// same account from the same address accumulate in ONE budget, so
// rotating between endpoints (password change, 2FA setup/enable/
// disable, LDAP settings, sensitive actions) cannot reset or dodge
// the lockout.
func reauthAttemptKey(r *http.Request, username string) string {
	return "reauth:" + netutil.ClientIP(r) + ":" + username
}

// reauthBlocked answers 429 when the shared reauth budget for this
// address+account is exhausted. Every primary-admin reauth surface
// checks it BEFORE running the password KDF or spending a TOTP
// code (round 15: the password-change, 2FA and LDAP paths used to
// verify with no tracker at all, so a hijacked session could guess
// the current password / 6-digit code without limit).
func (ws *WebServer) reauthBlocked(w http.ResponseWriter, r *http.Request, username string) bool {
	if ws.reauthTracker().IsBlocked(reauthAttemptKey(r, username)) {
		httpx.WriteJSONError(w, http.StatusTooManyRequests,
			"Too many failed re-authentication attempts; try again later")
		return true
	}
	return false
}

// recordReauthFailure spends one guess from the shared budget. An
// empty submission is a missing credential, not a guess, and never
// spends budget (the requireSensitiveReauth rule): a UI prompt the
// operator dismisses must not lock the real admin out.
func (ws *WebServer) recordReauthFailure(r *http.Request, username, submitted string) {
	if strings.TrimSpace(submitted) != "" {
		ws.reauthTracker().RecordFailure(reauthAttemptKey(r, username))
	}
}

// recordReauthSuccess clears the shared budget after a fully
// successful re-authentication (all factors that apply passed).
func (ws *WebServer) recordReauthSuccess(r *http.Request, username string) {
	ws.reauthTracker().RecordSuccess(reauthAttemptKey(r, username))
}

// requireSensitiveReauth gates a sensitive action (backup
// export/restore, admin-path regeneration, admin management,
// backup-bot changes) behind the caller's OWN current password
// plus TOTP when enrolled (primary: panel TOTP; additional
// admin: their own TOTP). Guesses are rate-limited per
// address+account. Returns false after writing the refusal.
func (ws *WebServer) requireSensitiveReauth(w http.ResponseWriter, r *http.Request, password, code string) bool {
	identity := ws.sessionIdentity(r)
	key := reauthAttemptKey(r, identity.Username)
	tracker := ws.reauthTracker()
	if tracker.IsBlocked(key) {
		httpx.WriteJSONError(w, http.StatusTooManyRequests,
			"Too many failed re-authentication attempts; try again later")
		return false
	}
	ok := false
	if identity.Primary {
		ok = ws.reauthCurrentPassword(password)
		if ok && ws.authSettings.TOTPEnabledNow() {
			ok = auth.ValidateTOTP(ws.authSettings.GetTOTPSecret(), strings.TrimSpace(code)) &&
				ws.spendTOTP(identity.Username, strings.TrimSpace(code))
		}
	} else {
		if _, found := ws.verifyPanelAdmin(identity.Username, password); found {
			ok = true
			if secret, enabled := ws.panelAdminTOTP(identity.Username); enabled {
				ok = auth.ValidateTOTP(secret, strings.TrimSpace(code)) &&
					ws.spendTOTP(identity.Username, strings.TrimSpace(code))
			}
		}
	}
	if !ok {
		if strings.TrimSpace(password) != "" {
			tracker.RecordFailure(key)
		}
		httpx.WriteJSONError(w, http.StatusUnauthorized,
			"reauth_required: current_password (and two-factor code when enabled) is required for this action")
		return false
	}
	tracker.RecordSuccess(key)
	return true
}

// requireAuth gates dashboard APIs behind a valid session token (Bearer header
// or X-API-Key) or the master REST API key.
func (ws *WebServer) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return ws.authGate(next, false)
}

// requireAuthStream is requireAuth plus ?token=, which only EventSource needs
// because it cannot send headers. It is deliberately not accepted everywhere: a
// token in a query string is copied into access logs, browser history and
// Referer headers, so the exception is scoped to the two SSE routes.
//
// The method guard is inside the gate rather than in front of it, so an
// unauthenticated caller is told to authenticate rather than told which verbs the
// route takes.
func (ws *WebServer) requireAuthStream(next http.HandlerFunc) http.HandlerFunc {
	return ws.authGate(streamGetOnly(next), true)
}

// streamGetOnly refuses every verb but GET on an event stream.
//
// The SSE handler had no method guard of its own, and it is the one handler in the
// project where that costs something other than tidiness: it reserves one of
// maxSSEClients subscriber slots for the life of the connection. A POST or a PUT
// took a slot exactly as a GET did.
//
// HEAD is refused too, which is against this project's usual reading of RFC 9110
// §9.1 — a resource that serves GET should serve HEAD. The reason is the same one
// that applies to the subscriber-portal routes: net/http runs the handler for a
// HEAD and discards whatever it writes, and this handler does not return. So a
// HEAD holds a subscriber slot for as long as the caller keeps the connection
// open while being structurally unable to deliver a single event — it pays the
// whole cost of the thing the slot cap exists to ration, and receives nothing.
// The URL is also the one place in this codebase where a credential legitimately
// appears in a query string, which is precisely the shape that gets pasted into a
// chat window and fetched by a preview crawler.
func streamGetOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			httpx.WriteMethodNotAllowed(w, "GET")
			return
		}
		next(w, r)
	}
}

func (ws *WebServer) authGate(next http.HandlerFunc, allowQueryToken bool) http.HandlerFunc {
	// The v2.2.0 scope rule rides through here: tokenAuthorized is
	// sessions-only, so the dashboard mux refuses the master REST key.
	return ws.authGateWith(ws.tokenAuthorized, next, allowQueryToken)
}

// tokenAuthorized accepts a live dashboard session or the master API key
// (compared in constant time to prevent timing attacks).
//
// v2.2.0 scoping: the master REST key no longer authorizes dashboard admin
// routes. One credential passing both surfaces meant a leaked REST key (the
// one credential that rides HTTP headers in integrations and CI logs) was a
// full panel takeover — settings, credentials, LDAP mode, everything. The
// REST key keeps its full power on /api/v1|/api/v2 (the API router's own
// SecurityMiddleware); here, only a real dashboard session counts.
func (ws *WebServer) tokenAuthorized(token string) bool {
	return ws.sessionValid(token)
}

// tokenAuthorizedWithMasterKey is the recovery-path variant: a live session,
// or the master key (constant-time). Mounted on exactly one route —
// /api/auth/unlock, the lockout lifeline the root-local TUI calls with the
// key because it has no dashboard session to present.
func (ws *WebServer) tokenAuthorizedWithMasterKey(token string) bool {
	if ws.sessionValid(token) {
		return true
	}
	if strings.HasPrefix(token, crypto.APIKeyPrefix) {
		return subtle.ConstantTimeCompare([]byte(token), []byte(ws.settings.GetAPIKey())) == 1
	}
	return false
}

// requireAuthWithMasterKey is requireAuth plus the master-key acceptance
// above. One route may use it; everything else uses requireAuth.
func (ws *WebServer) requireAuthWithMasterKey(next http.HandlerFunc) http.HandlerFunc {
	return ws.authGateWith(ws.tokenAuthorizedWithMasterKey, next, false)
}

func (ws *WebServer) authGateWith(authorized func(string) bool, next http.HandlerFunc, allowQueryToken bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if allowQueryToken && ws.sseTicketAuthorized(r) {
			next(w, r)
			return
		}
		token := r.Header.Get("X-API-Key")
		authHeader := r.Header.Get("Authorization")
		if authHeader != "" && strings.HasPrefix(authHeader, "Bearer ") {
			token = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
		}
		if token == "" || !authorized(token) {
			w.Header().Set("Content-Type", "application/json")
			httpx.WriteJSONError(w, http.StatusUnauthorized, "Unauthorized: session expired, please login again")
			return
		}
		// Multi-admin role gate: viewer is read-only, operator runs
		// clients/policies only. The master-key recovery route carries no
		// session identity and keeps its historical full access.
		if ws.sessions != nil {
			id, isSession := ws.sessions.Identity(token)
			// Round 58: a presented session token whose
			// identity no longer resolves (revoked between
			// Validate and Identity) must not proceed --
			// sessionIdentity would fall back to primary
			// admin. Only non-session credentials (master
			// key recovery route) may skip identity.
			if !isSession && strings.HasPrefix(token, service.SessionTokenPrefix) {
				w.Header().Set("Content-Type", "application/json")
				httpx.WriteJSONError(w, http.StatusUnauthorized, "Unauthorized: session expired, please login again")
				return
			}
			if isSession {
				if !roleAllowed(id.Role, r.Method, cleanRequestPath(r.URL.Path)) {
					w.Header().Set("Content-Type", "application/json")
					httpx.WriteJSONError(w, http.StatusForbidden,
						"Your panel role ("+id.Role+") cannot perform this action")
					return
				}
			}
		}
		next(w, r)
	}
}

func (ws *WebServer) sessionValid(token string) bool {
	return ws.sessions != nil && ws.sessions.Validate(token)
}

func (ws *WebServer) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// POST only, checked ahead of the lockout counter. Logging in is not idempotent and the
	// credentials are read from the body, so no other verb could ever have succeeded — but they
	// reached the decode and were answered 400, which reads as "your payload is malformed" when
	// the real answer is "wrong verb". A rejected verb is also not a credential guess, so it must
	// not spend one of the attempts that lock the address out.
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}

	// The lockout key is the effective client when it is trustworthy — i.e. the
	// address a DECLARED proxy forwarded — and the immediate peer otherwise.
	// Keying on a spoofable value (A-01/B-09) let an attacker rotate it per
	// request and brute-force without ever hitting the lockout, while also
	// growing the tracker map without bound.
	clientIP := netutil.ClientIP(r)

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		// Code is the TOTP value when two-factor is enabled, and is ignored
		// otherwise (an enrolled operator who has since disabled 2FA re-logs
		// with their stored autofill intact).
		Code string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request format or payload too large")
		return
	}
	loginKey := "admin\x00" + clientIP + "\x00" + strings.ToLower(strings.TrimSpace(req.Username))
	// Round 87: reserve the attempt atomically BEFORE any verify
	// (LDAP bind, KDF queue, panel-admin check). Checking IsBlocked
	// here and recording the failure after verify let a parallel
	// batch queue dozens of guesses behind the KDF/LDAP latency,
	// all of which had "passed" the lockout check. The reservation
	// is held for the whole request and released after the
	// success/failure bookkeeping below; a busy verdict (slots
	// held by in-flight attempts, none failed yet) is a retryable
	// 503, never a fake 10-minute lockout for a legitimate user.
	if ws.loginLimiter != nil {
		releaseAttempt, verdict := ws.loginLimiter.ReserveAttempt(loginKey)
		switch verdict {
		case service.LoginBlocked:
			httpx.WriteJSONError(w, http.StatusTooManyRequests, "Too many failed login attempts. This address is locked for 10 minutes (the operator can unlock it sooner: Settings → Login Lockouts).")
			return
		case service.LoginBusy:
			httpx.WriteJSONError(w, http.StatusServiceUnavailable, "Too many authentication attempts; try again shortly")
			return
		}
		defer releaseAttempt()
	}

	// Two credential sources, ordered by the auth record's login mode: the
	// local record, the directory, or the directory falling back to the local
	// record. All of them collapse to one boolean and one failure string — a
	// prober must not learn which paths exist from an answer.
	ok, weak := false, false
	identity := service.SessionIdentity{Username: ws.primaryUsername(), Role: roleAdmin, Primary: true}
	mode := ws.authSettings.GetLDAPLoginMode()
	ldapTried := false
	if cfgSnap, ldapOn := ws.authSettings.LDAPConfigNow(); ldapOn && (mode == "ldap" || mode == "both") {
		ldapTried = true
		cfg := auth.LDAPConfig{
			ServerURL:    cfgSnap.ServerURL,
			BindDN:       cfgSnap.BindDN,
			BindPassword: cfgSnap.BindPassword,
			BaseDN:       cfgSnap.BaseDN,
			UserAttr:     cfgSnap.UserAttr,
		}
		if ws.ldapAuth.Authenticate(req.Username, req.Password, cfg) == nil {
			// The directory decides whether the credentials are real; this
			// panel decides who may log in. The daemon has exactly one admin
			// account, so only the entry naming that account may pass —
			// without this check every user under the BaseDN would
			// authenticate into full panel admin.
			adminUser, _, _ := ws.settings.AdminCredentials()
			if adminUser == "" {
				adminUser = "admin"
			}
			if subtle.ConstantTimeCompare([]byte(req.Username), []byte(adminUser)) == 1 {
				ok = true
			}
		} else if mode == "both" {
			// The directory did not take the credentials; "both" means the
			// local record still gets its chance.
			var busy bool
			ok, weak, busy = ws.verifyAdminPasswordCtx(r.Context(), req.Username, req.Password)
			if busy {
				httpx.WriteJSONError(w, http.StatusServiceUnavailable, "Too many authentication attempts; try again shortly")
				return
			}
		}
	} else if !ldapTried {
		var busy bool
		ok, weak, busy = ws.verifyAdminPasswordCtx(r.Context(), req.Username, req.Password)
		if busy {
			httpx.WriteJSONError(w, http.StatusServiceUnavailable, "Too many authentication attempts; try again shortly")
			return
		}
	}
	// Additional panel accounts (admin/operator/viewer) with their own
	// passwords. LDAP-only mode stays primary-only, as before.
	// The check runs even when the primary already matched, so
	// response timing does not reveal which account class a
	// username belongs to.
	if mode != "ldap" {
		if account, found := ws.verifyPanelAdmin(req.Username, req.Password); found && !ok {
			ok = true
			weak = false
			identity = service.SessionIdentity{Username: account.Username, Role: account.Role}
		}
	}

	// Second factor. Checked only after a primary factor has already passed:
	// asking for a code up front would confirm that 2FA is on without any
	// credential at all.
	//
	// A failure here answers with twofactor_required so the login form can
	// reveal the code field for exactly this case. The generic "Invalid
	// credentials" body alone gave the front end no way to tell "wrong
	// password" from "right password, missing second factor" — so the form
	// revealed the 2FA row on every bad password, and a first-time operator
	// was presented with a TWO-FACTOR CODE box on an install where 2FA had
	// never been enrolled. The flag tells the truth without turning the
	// response into an oracle: it only ever appears after the primary
	// credential has already verified, so an unauthenticated prober learns
	// nothing they could not learn by guessing the password correctly.
	twofactorRequired := false
	if ok {
		// Primary: panel TOTP. Additional admin: their own TOTP
		// when enrolled (per-account, round 4).
		secret, totpOn := "", false
		if identity.Primary && ws.authSettings.TOTPEnabledNow() {
			secret, totpOn = ws.authSettings.GetTOTPSecret(), true
		} else if !identity.Primary {
			secret, totpOn = ws.panelAdminTOTP(identity.Username)
		}
		if totpOn {
			code := strings.TrimSpace(req.Code)
			if !auth.ValidateTOTP(secret, code) || !ws.spendTOTP(identity.Username, code) {
				ok = false
				twofactorRequired = true
			}
		}
	}

	if !ok {
		if ws.loginLimiter != nil {
			ws.loginLimiter.RecordFailure(loginKey)
		}
		if twofactorRequired {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":              "Invalid credentials",
				"twofactor_required": true,
			})
			return
		}
		httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}

	if ws.loginLimiter != nil {
		ws.loginLimiter.RecordSuccess(loginKey)
	}

	// Mint a real server-side session token (wpdns_session_...) that the
	// requireAuth middleware validates on every subsequent dashboard call.
	var token string
	if ws.sessions != nil {
		token = ws.sessions.CreateFor(identity)
	} else {
		tokBytes := make([]byte, 16)
		_, _ = rand.Read(tokBytes)
		token = "wpdns_session_" + hex.EncodeToString(tokBytes)
	}

	adminUser := identity.Username

	needsAttention := identity.Primary && (weak || ws.adminPasswordNeedsAttention())

	_ = json.NewEncoder(w).Encode(map[string]any{
		"token":    token,
		"username": adminUser,
		"role":     identity.Role,
		"primary":  identity.Primary,
		// password_weak is the accurate name: the stored password fails the current
		// policy, which is no longer the same thing as literally being "admin".
		"password_weak": needsAttention,
		// is_default_password is kept because shipped dashboards read it. It carries
		// the same value now and can go once no old asset bundle is in the field.
		"is_default_password": needsAttention,
	})
}

// presentedSessionToken returns the bearer credential the caller authenticated
// with, using the same derivation authGate uses. It is the only honest input to
// a logout: the request must revoke the exact session it arrived on, never a
// token named in a body an attacker controls.
func presentedSessionToken(r *http.Request) string {
	token := r.Header.Get("X-API-Key")
	if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
		token = strings.TrimSpace(strings.TrimPrefix(authHeader, "Bearer "))
	}
	return token
}

// handleAuthLogout revokes the presented dashboard session server-side.
//
// The dashboard's "Sign Out" button used to only drop the token from
// localStorage, which is not a logout: the session stayed live on the daemon for
// the rest of its 24-hour lifetime, so any copy of that token — a shared
// browser, a proxy log, a captured Authorization header — kept full dashboard
// access after the operator believed they had signed out.
//
// Exactly one session dies: the one this request carried. Sibling sessions (the
// operator's phone, a second tab on another machine) are deliberately untouched
// — DeleteAll is the credential-change hammer, not what a sign-out button means.
// The master REST key is refused rather than accepted-and-ignored, so a caller is
// never told a credential was retired when nothing happened.
func (ws *WebServer) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	token := presentedSessionToken(r)
	if !strings.HasPrefix(token, service.SessionTokenPrefix) {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Not a dashboard session: the REST API key has no session to revoke")
		return
	}
	if ws.sessions != nil {
		ws.sessions.Delete(token)
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
}

func (ws *WebServer) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// Read-only, so GET and HEAD and nothing else. It answered every verb before, including the
	// POST a cross-site form can send — the session gate rejects that first, but an endpoint
	// that agrees to a verb it has no meaning for is one more thing the gate has to be right about.
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	identity := ws.sessionIdentity(r)
	needsAttention := identity.Primary && ws.adminPasswordNeedsAttention()
	_ = json.NewEncoder(w).Encode(map[string]any{
		"username":            identity.Username,
		"role":                identity.Role,
		"primary":             identity.Primary,
		"password_weak":       needsAttention,
		"is_default_password": needsAttention,
		// The dashboard's 2FA prompts key off this; without it the
		// UI could not tell an enrolled admin from a fresh one.
		"totp_enabled": func() bool {
			if identity.Primary {
				return ws.authSettings.TOTPEnabledNow()
			}
			_, on := ws.panelAdminTOTP(identity.Username)
			return on
		}(),
		"totp_scope": "per-account",
	})
}

// handleConfigServer changes the admin credentials.
//
// Three rules that the previous version did not follow: the current password has
// to be supplied before either credential moves, so a hijacked session or a
// cross-site request cannot silently take the account over; the new password is
// held to the same strength policy the installer applies, and the reason for a
// rejection is returned so the operator can act on it; and a request that
// changes nothing does not mint a session, which used to hand out a fresh token
// to anyone who could reach the endpoint with an empty body.
func (ws *WebServer) handleConfigServer(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		AdminUsername   string `json:"admin_username"`
		AdminPassword   string `json:"admin_password"`
		CurrentPassword string `json:"current_password"`
		// Code is the second factor, required when 2FA is enabled: a hijacked
		// session plus a stolen password must still not be enough to rotate the
		// credential the session lives on.
		Code string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	// The credentials are read once, up front. This handler used to hold a write
	// lock across its whole body — including the deliberately slow re-auth KDF —
	// which meant every dashboard login stalled behind a password change. The lock
	// now lives inside UpdateAndPersist and covers only the apply-and-store step,
	// which is the part that has to be atomic.
	currentUser, currentVerifier, _ := ws.settings.AdminCredentials()
	if currentUser == "" {
		currentUser = "admin"
	}

	wantUser := req.AdminUsername != "" && req.AdminUsername != currentUser
	wantPass := req.AdminPassword != ""
	if !wantUser && !wantPass {
		// Nothing to do. Say so plainly instead of issuing a token.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success":  true,
			"changed":  false,
			"username": currentUser,
		})
		return
	}

	// Re-authenticate before touching anything, under the shared
	// reauth tracker (round 15): this path used to verify the
	// current password with no lockout at all, so a hijacked
	// session could guess it without limit. Password first, then
	// the second factor: totpGate clears the budget on success,
	// so checking the code first would erase the record of every
	// wrong-password guess that carried a fresh valid code.
	identity := ws.sessionIdentity(r)
	if ws.reauthBlocked(w, r, identity.Username) {
		return
	}
	release, acquired := ws.acquireKDF(r.Context())
	if !acquired {
		httpx.WriteJSONError(w, http.StatusServiceUnavailable, "Too many authentication attempts; try again shortly")
		return
	}
	reauth := crypto.VerifyPassword(currentVerifier, req.CurrentPassword)
	release()
	if !reauth {
		ws.recordReauthFailure(r, identity.Username, req.CurrentPassword)
		clientIP := netutil.ClientIP(r)
		log.Printf("[Web] Rejected credential change from %s: current password did not match", clientIP)
		httpx.WriteJSONError(w, http.StatusForbidden, "Current password is incorrect")
		return
	}
	// Second factor when 2FA is in force (totpGate records a wrong
	// code and clears the budget on a right one). With 2FA off the
	// password success itself clears the budget.
	if ws.authSettings.TOTPEnabledNow() {
		if !ws.totpGate(w, r, req.Code) {
			return
		}
	} else {
		ws.recordReauthSuccess(r, identity.Username)
	}

	newUser := currentUser
	if wantUser {
		if len(req.AdminUsername) > 64 || strings.TrimSpace(req.AdminUsername) != req.AdminUsername {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Username must be at most 64 characters with no leading or trailing spaces")
			return
		}
		newUser = req.AdminUsername
		// Username is the login identity: renaming the primary onto
		// an additional account's name would create two different
		// accounts answering to one name (and the additional admin
		// would bypass the primary's TOTP). Refuse the collision.
		for _, a := range ws.loadPanelAdmins() {
			if a.Username == newUser {
				httpx.WriteJSONError(w, http.StatusConflict, "Username is already used by another panel account")
				return
			}
		}
	}

	var hashed string
	if wantPass {
		// Validate against the username that will be in force, so a rename plus a
		// password equal to the new name is caught in the same request.
		if err := crypto.ValidatePasswordStrength(newUser, req.AdminPassword); err != nil {
			// The policy's own reason goes back verbatim: "too short" and "must not
			// contain the username" call for different second attempts, and a generic
			// rejection makes the operator guess which one they hit.
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		var herr error
		hashed, herr = crypto.HashPassword(req.AdminPassword)
		if herr != nil {
			log.Printf("[Web] Could not hash the new admin password: %v", herr)
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not store the new password")
			return
		}
	}

	// Everything validated. UpdateAndPersist applies and stores under one lock and
	// restores every field if the write fails, so the running process and the
	// database cannot disagree about the password.
	if err := ws.settings.UpdateAndPersist(
		func(m *database.MutableSettings) {
			m.AdminUsername = newUser
			if wantPass {
				m.AdminPassword = hashed
				// The new password passed the current policy, so the nag is satisfied.
				m.AdminPasswordWeak = false
			}
		},
		func(s *database.ServerSettings) error { return ws.db.SetSetting("server", s) },
	); err != nil {
		log.Printf("[Web] Could not persist the admin credentials: %v", err)
		httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save settings")
		return
	}

	resp := map[string]any{
		"success":  true,
		"changed":  true,
		"username": newUser,
	}

	if wantPass {
		// A password change invalidates every session, including the caller's, so
		// a stolen token stops working. The caller gets one replacement.
		if ws.sessions != nil {
			ws.sessions.DeleteAll()
			resp["token"] = ws.sessions.Create()
		}
		log.Printf("[Web] Admin password changed; all sessions invalidated")
	}

	_ = json.NewEncoder(w).Encode(resp)
}

func (ws *WebServer) handleRegenerateAPIKey(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		key := ws.settings.GetAPIKey()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true,
			"api_key": key,
			"data": map[string]string{
				"api_key": key,
			},
		})
		return
	case http.MethodPost:
		// Fall through to rotation. The second factor is enforced below the
		// body decode, so the gate can read the code the rotation request
		// carries.
	default:
		// Anything else used to rotate the key, so a HEAD from a link-preview
		// fetcher or a stray retry silently invalidated every integration. HEAD is
		// refused here rather than served, which is the one place in this codebase
		// that is true: the body a HEAD would not receive is the key itself, and
		// the verb reaches this endpoint only by accident.
		httpx.WriteMethodNotAllowed(w, "GET, POST")
		return
	}

	// The second factor gates the rotation when 2FA is on. GET (the read above)
	// is not gated: showing the key to an authenticated operator is its
	// documented purpose, and the panel cannot rotate what it cannot read.
	//
	// The current password is asked for unconditionally (v2.2.0 remediation):
	// rotation IS a credential change, and with 2FA off a hijacked session
	// used to be able to rotate the master key with nothing but the session.
	//
	// v2.1.0 B-03 remediation: the code is read from the JSON BODY — the same
	// place /api/config/server reads it from — with the query string kept as a
	// fallback. The previous query-only form made rotation impossible from the
	// dashboard (the panel posts a JSON body and had nowhere to put a code),
	// so an operator with 2FA on had to disable 2FA to rotate a leaked key.
	var payload struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&payload)
	}
	code := r.URL.Query().Get("code")
	if payload.Code != "" {
		code = payload.Code
	}
	if !ws.requireSensitiveReauth(w, r, payload.CurrentPassword, code) {
		return
	}

	newKey := crypto.GenerateAPIKey()

	// Without the rollback inside UpdateAndPersist the running process would honour
	// a key that is not in the database, so the operator's integrations would work
	// until the next restart and then all fail at once.
	if err := ws.settings.UpdateAndPersist(
		func(m *database.MutableSettings) { m.APIKey = newKey },
		func(s *database.ServerSettings) error { return ws.db.SetSetting("server", s) },
	); err != nil {
		log.Printf("[Web] Could not persist the regenerated API key: %v", err)
		httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the new API key")
		return
	}
	log.Printf("[Web] REST API key regenerated")

	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": true,
		"api_key": newKey,
		"data": map[string]string{
			"api_key": newKey,
		},
	})
}

// handleRegenerateAdminPath swaps the hidden admin namespace for a freshly
// generated one, on the request of an already-authenticated operator.
//
// The regeneration is a destructive act dressed as a settings change: every
// bookmark, dashboard tab, SSE stream, REST integration and reverse-proxy rule
// that names the old path stops working the moment this returns, because
// BuildHandler's router reads the path from the settings on every request. That
// immediacy is the point — the plan's transition behaviour is "old path dies at
// once", which is what makes a leaked path revocable — but it must never happen
// by accident, so the body has to carry an explicit confirmation flag and
// anything else is refused with an explanation rather than a bare 400.
//
// Every session is deleted along with the path. The operator who regenerated it
// holds a token minted while the old namespace was live, and the whole point of
// the workflow is that the old coordinates can no longer be trusted; re-login at
// the new URL is one form and no data was lost.
func (ws *WebServer) handleRegenerateAdminPath(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Confirm         bool   `json:"confirm"`
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !req.Confirm {
		httpx.WriteJSONError(w, http.StatusBadRequest,
			`Regenerating the admin path requires {"confirm":true} — every bookmark, integration and session under the old path stops working immediately`)
		return
	}

	if !ws.requireSensitiveReauth(w, r, req.CurrentPassword, req.Code) {
		return
	}
	newPath := GenerateAdminPath()

	// UpdateAndPersist rolls the field back if the database write fails, so the
	// running router and the stored record cannot end up naming two different
	// namespaces.
	if err := ws.settings.UpdateAndPersist(
		func(m *database.MutableSettings) { m.AdminPath = newPath },
		func(s *database.ServerSettings) error { return ws.db.SetSetting("server", s) },
	); err != nil {
		log.Printf("[Web] Could not persist the regenerated admin path: %v", err)
		httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the new admin path")
		return
	}

	if ws.sessions != nil {
		ws.sessions.DeleteAll()
	}
	log.Printf("[Web] Admin path regenerated; all sessions invalidated")

	_ = json.NewEncoder(w).Encode(map[string]any{
		"success":    true,
		"admin_path": newPath,
		"data": map[string]string{
			"admin_path": newPath,
		},
	})
}

// handleSubscriptionSettings reads and writes the subscriber-surface record
// (v2.1 Phase 4). GET returns the snapshot; POST validates, persists atomically,
// and reports exactly what happened — including the restart question this build
// never has to ask, because the subscription origin is rendered per request
// rather than bound at startup.
//
// The certificate rule is checked at save time, not at restart time: a
// subscription domain that differs from the panel's must already carry a
// certificate naming it, so an operator cannot hand out links to an origin the
// daemon cannot serve.
func (ws *WebServer) handleSubscriptionSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet:
		snap := ws.subSettings.Snapshot()
		_ = json.NewEncoder(w).Encode(snap)
		return
	case http.MethodPost:
		// Fall through to the save path.
	default:
		httpx.WriteMethodNotAllowed(w, "GET, POST")
		return
	}

	if ws.subSettings == nil {
		httpx.WriteJSONError(w, http.StatusInternalServerError, "subscription settings are not initialised")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var in SubscriptionSettingsInput
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request format")
		return
	}

	// ThemeCSS is bounded here already, ahead of Phase 7's full sanitiser: a
	// multi-megabyte "stylesheet" is a memory lever whether or not it is
	// malicious, and the limit is cheap to enforce at the door.
	const maxThemeCSS = 64 * 1024
	if len(in.ThemeCSS) > maxThemeCSS {
		httpx.WriteJSONError(w, http.StatusBadRequest, "the custom CSS exceeds the 64 KiB limit")
		return
	}

	normalized, problem := ws.sanitizeSubscriptionSnapshot(in)
	if problem != "" {
		httpx.WriteJSONError(w, http.StatusBadRequest, problem)
		return
	}

	// Validate the certificate relationship against the NORMALISED values
	// before anything persists. The probe borrows the live records' pointers —
	// it is read-only and lives for this request, so there is nothing to
	// serialise and nothing to race: no goroutine outside this handler can
	// reach it.
	probe := &database.SubscriptionSettings{
		Enabled:             normalized.Enabled,
		Domain:              normalized.Domain,
		Port:                normalized.Port,
		URIPath:             normalized.URIPath,
		Title:               normalized.Title,
		ThemeCSS:            normalized.ThemeCSS,
		CertPath:            normalized.CertPath,
		KeyPath:             normalized.KeyPath,
		UsePanelCertificate: normalized.UsePanelCertificate,
	}
	saved := &WebServer{settings: ws.settings, tlsSettings: ws.tlsSettings, subSettings: probe}
	if problem := saved.validateSubscriptionCertificate(); problem != "" {
		httpx.WriteJSONError(w, http.StatusBadRequest, problem)
		return
	}

	if err := ws.subSettings.Apply(database.SubscriptionSnapshot{
		Enabled:             normalized.Enabled,
		Domain:              normalized.Domain,
		Port:                normalized.Port,
		URIPath:             normalized.URIPath,
		Title:               normalized.Title,
		ThemeCSS:            normalized.ThemeCSS,
		CertPath:            normalized.CertPath,
		KeyPath:             normalized.KeyPath,
		UsePanelCertificate: normalized.UsePanelCertificate,
		// The sanitiser derived this from the port the operator submitted —
		// dropping it here would silently unmark every deliberate portal
		// port, and the next panel-port change would copy-follow it.
		PortExplicit: normalized.PortExplicit,
	}, func(s *database.SubscriptionSettings) error { return ws.db.SetSetting("subscription", s) }); err != nil {
		log.Printf("[Web] Could not persist subscription settings: %v", err)
		httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the subscription settings")
		return
	}

	// Rebind the dedicated subscriber listener to match what was just saved.
	// Without this the port field only affected the text of future links, and an
	// operator who changed it got a URL nothing answered on until the next
	// restart — which is precisely the "this card does nothing" report.
	//
	// A bind failure does not roll the save back: the record is persisted and the
	// portal routes remain reachable on the panel's own port, so the honest
	// answer is to report the conflict rather than to pretend the change did not
	// happen. listener_error carries the reason so the card can show it.
	listenerErr := ws.bindSubscriberListener(context.Background(), false)

	log.Printf("[Web] Subscription settings saved (domain=%q use_panel_cert=%v enabled=%v port=%d)",
		normalized.Domain, normalized.UsePanelCertificate, normalized.Enabled, normalized.Port)

	resp := map[string]any{
		"success": true,
		// restart_required is stated rather than implied: the whole record —
		// including the subscriber listener — now applies live, and the field
		// stays so a future dedicated-listener mode can flip it without changing
		// the response contract.
		"restart_required": false,
		"subscription":     ws.subSettings.Snapshot(),
		// The recomputed origin, because the saved record changes it: the client
		// cards build Reg Link and Bot Card URLs from the origin the config
		// endpoint carries, and a save that left the dashboard on the old port
		// handed out links nothing answered on — the exact report this endpoint
		// exists to prevent.
		"subscription_origin": ws.subscriptionOrigin(),
	}
	if listenerErr != nil {
		resp["listener_error"] = listenerErr.Error()
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// handleAuthUnlock lifts login lockouts on an authenticated operator's word.
// POST /<admin-path>/api/auth/unlock, body {"ip":"203.0.113.9"} (optional —
// empty clears every tracked address). Behind requireAuth and, when the
// caller's own 2FA is on, behind identityTOTPGate: the endpoint exists
// precisely to undo a security
// control, so it must not be cheaper to reach than the control itself. This
// is what the TUI's "unlock" entry calls, which is the only way to reach the
// tracker's in-memory state without restarting the daemon.
func (ws *WebServer) handleAuthUnlock(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		Code string `json:"code"`
		IP   string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "the request body could not be read as JSON")
		return
	}
	// Second factor first: a stolen dashboard session must not be able to
	// unlock brute-force attempts against itself. The factor is the
	// caller's own (round 80), not always the primary's.
	if !ws.identityTOTPGate(w, r, req.Code) {
		return
	}

	ip := strings.TrimSpace(req.IP)
	if ip != "" {
		if cleared := ws.loginLimiter.Reset(ip); cleared {
			log.Printf("[Web] Login lockout cleared for %s by the operator", ip)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "cleared": 1, "ip": ip})
		} else {
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "cleared": 0, "ip": ip})
		}
		return
	}
	cleared := ws.loginLimiter.ResetAll()
	log.Printf("[Web] Login lockouts cleared for %d address(es) by the operator", cleared)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "cleared": cleared})
}
