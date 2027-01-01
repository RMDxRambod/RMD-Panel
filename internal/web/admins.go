package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/auth"
	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/service"
)

// Multi-admin panel accounts.
//
// The primary account (server settings) always exists, is always an
// enabled admin, and cannot be deleted, disabled or demoted through this
// API — it is the recovery path. Additional accounts live in the
// encrypted settings bucket with their own hashed passwords and one of
// three roles:
//
//	admin    everything
//	operator clients + policies + logs (no settings, admins,
//	         backup, bot tokens or updates)
//	viewer   read-only
//
// Role enforcement lives in authGate (roleAllowed); this file is CRUD
// plus the login lookup. Sessions carry the identity, and disabling,
// deleting or re-passwording an account revokes its sessions at once.

const panelAdminsSettingKey = "panel_admins"

// panelAdminsMu serialises every additional-admin mutation
// (round 14): create/update/delete/TOTP each load-modify-save the
// whole list, and unlocked they resurrected a deleted/disabled
// account from a stale snapshot and lost a concurrent create.
// Reauth (password KDF) runs BEFORE the lock; the list is then
// reloaded inside it.
var panelAdminsMu sync.Mutex

const (
	roleAdmin    = "admin"
	roleOperator = "operator"
	roleViewer   = "viewer"
)

type panelAdmin struct {
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	Role         string `json:"role"`
	Enabled      bool   `json:"enabled"`
	CreatedAt    int64  `json:"created_at,omitempty"`
	UpdatedAt    int64  `json:"updated_at,omitempty"`
	// Per-account TOTP (round 4): additional admins were
	// password-only while the primary had 2FA. Secret is sealed
	// with the settings bucket like the password hash.
	TOTPSecret        string `json:"totp_secret,omitempty"`
	TOTPPendingSecret string `json:"totp_pending_secret,omitempty"`
	TOTPEnabled       bool   `json:"totp_enabled,omitempty"`
}

type panelAdminView struct {
	Username    string `json:"username"`
	Role        string `json:"role"`
	Enabled     bool   `json:"enabled"`
	Primary     bool   `json:"primary"`
	TOTPEnabled bool   `json:"totp_enabled"`
	CreatedAt   int64  `json:"created_at,omitempty"`
	UpdatedAt   int64  `json:"updated_at,omitempty"`
}

func normalizeRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case roleAdmin, roleOperator, roleViewer:
		return strings.ToLower(strings.TrimSpace(role))
	}
	return ""
}

func (ws *WebServer) primaryUsername() string {
	username, _, _ := ws.settings.AdminCredentials()
	if username == "" {
		username = "admin"
	}
	return username
}

func (ws *WebServer) loadPanelAdmins() []panelAdmin {
	var admins []panelAdmin
	if ws.db != nil {
		_ = ws.db.GetSetting(panelAdminsSettingKey, &admins)
	}
	if admins == nil {
		admins = []panelAdmin{}
	}
	return admins
}

func (ws *WebServer) savePanelAdmins(admins []panelAdmin) error {
	return ws.db.SetSetting(panelAdminsSettingKey, admins)
}

func (ws *WebServer) panelAdminViews() []panelAdminView {
	views := []panelAdminView{{
		Username: ws.primaryUsername(), Role: roleAdmin, Enabled: true, Primary: true,
		TOTPEnabled: ws.authSettings.TOTPEnabledNow(),
	}}
	for _, a := range ws.loadPanelAdmins() {
		views = append(views, panelAdminView{
			Username: a.Username, Role: a.Role, Enabled: a.Enabled,
			TOTPEnabled: a.TOTPEnabled,
			CreatedAt:   a.CreatedAt, UpdatedAt: a.UpdatedAt,
		})
	}
	return views
}

// verifyPanelAdmin checks an additional account's credentials. The KDF
// runs under the same gate as the primary login, and always runs (a dummy
// verifier for unknown/disabled names) so timing does not enumerate users.
func (ws *WebServer) verifyPanelAdmin(username, password string) (panelAdmin, bool) {
	// Scan every account with a hashed constant-time name
	// comparison: early break / raw compare leaked which names
	// exist (and their length) through timing.
	wantHash := sha256.Sum256([]byte(username))
	var found *panelAdmin
	for _, a := range ws.loadPanelAdmins() {
		nameHash := sha256.Sum256([]byte(a.Username))
		if subtle.ConstantTimeCompare(nameHash[:], wantHash[:]) == 1 {
			copy := a
			found = &copy
		}
	}
	verifier := crypto.DummyPasswordVerifier
	if found != nil {
		verifier = found.PasswordHash
	}
	release, acquired := ws.acquireKDF(context.Background())
	if !acquired {
		return panelAdmin{}, false
	}
	ok := crypto.VerifyPassword(verifier, password)
	release()
	if found == nil || !found.Enabled || !ok {
		return panelAdmin{}, false
	}
	return *found, true
}

// countEnabledAdmins counts enabled admin-role accounts including the
// primary. The last one can never be deleted/disabled/demoted.
func countEnabledAdmins(admins []panelAdmin, primaryPresent bool) int {
	n := 0
	if primaryPresent {
		n++
	}
	for _, a := range admins {
		if a.Enabled && a.Role == roleAdmin {
			n++
		}
	}
	return n
}

// guardLastAdmin refuses a change that would leave no enabled admin.
func guardLastAdmin(before, after []panelAdmin, primaryPresent bool) error {
	if countEnabledAdmins(before, primaryPresent) > 0 &&
		countEnabledAdmins(after, primaryPresent) == 0 {
		return fmt.Errorf("the last enabled admin cannot be deleted, disabled or demoted")
	}
	return nil
}

// sessionIdentity resolves the caller's identity from their session token.
func (ws *WebServer) sessionIdentity(r *http.Request) service.SessionIdentity {
	token := presentedSessionToken(r)
	if ws.sessions != nil && token != "" {
		if id, ok := ws.sessions.Identity(token); ok {
			if id.Username == "" {
				id.Username = ws.primaryUsername()
			}
			if id.Role == "" {
				id.Role = roleAdmin
			}
			return id
		}
	}
	// Round 58: a presented-but-invalid session token is
	// never the primary admin (revocation race). Only a
	// harness without a session manager / no token keeps
	// the historical single-admin fallback.
	if ws.sessions != nil && strings.HasPrefix(token, service.SessionTokenPrefix) {
		return service.SessionIdentity{Role: roleViewer}
	}
	return service.SessionIdentity{Username: ws.primaryUsername(), Role: roleAdmin, Primary: true}
}

// roleAllowed is the permission matrix enforced in authGate for every
// dashboard route. path is the inner path ("/api/...").
// secretReadPath names dashboard reads that hand out a credential: the
// master API key rides in /api/settings (and its own
// regenerate route), DoH tokens in /api/config/access, and the bot/backup
// records carry masked tokens plus order receipts. A non-admin who could
// read the master key would simply call the REST API as admin, so these
// stay admin-only even for GET. The backup-bot record is its own prefix:
// "/api/settings/backup" does not cover "/api/settings/backup-bot" (the
// match below requires a "/" boundary), and that record carries the
// backup bot's masked token, recipient and schedule — admin-only like
// the rest of the backup surface.
func secretReadPath(path string) bool {
	switch path {
	// /api/config is deliberately absent: handleConfig redacts the
	// credential fields for non-admin roles, so operator/viewer get
	// a safe read instead of a broken dashboard.
	case "/api/config/access", "/api/settings",
		"/api/settings/regenerate-api-key", "/api/auth/ldap":
		return true
	}
	for _, prefix := range []string{
		"/api/settings/bot", "/api/settings/backup",
		"/api/settings/backup-bot", "/api/admins",
	} {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

// selfTOTPPath matches exactly
// POST /api/admins/<username>/totp/<setup|enable|disable>.
// Round 80: viewer/operator enrol their OWN two-factor
// login; roleAllowed has no session username, so this
// shape check is the gate and handlePanelAdminTOTP
// enforces ownership (path username == session identity,
// own password + code, shared reauth lockout). Every
// other /api/admins route stays admin-only for them.
func selfTOTPPath(method, path string) bool {
	if method != http.MethodPost {
		return false
	}
	parts := strings.Split(path, "/")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "api" ||
		parts[2] != "admins" || parts[3] == "" ||
		parts[4] != "totp" {
		return false
	}
	switch parts[5] {
	case "setup", "enable", "disable":
		return true
	}
	return false
}

func roleAllowed(role, method, path string) bool {
	switch role {
	case roleAdmin, "":
		return true
	case roleReseller:
		// A reseller session reaches only its own scoped routes
		// (gated separately); on the dashboard matrix the one
		// thing it must always be able to do is log out.
		return path == "/api/auth/logout"
	case roleViewer:
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			return !secretReadPath(path)
		}
		// Logout and the SSE ticket are observation/session
		// mechanics; self-TOTP is own-account security.
		return path == "/api/auth/logout" ||
			path == "/api/auth/sse-ticket" ||
			selfTOTPPath(method, path)
	case roleOperator:
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			return !secretReadPath(path)
		}
		// Operators run subscribers and policies; everything else that
		// mutates (settings, admins, backup, update, TLS, API
		// keys, credentials) is admin-only.
		if selfTOTPPath(method, path) {
			return true
		}
		for _, prefix := range []string{
			"/api/clients", "/api/policies", "/api/cache/flush",
			"/api/auth/logout", "/api/auth/sse-ticket",
		} {
			if path == prefix || strings.HasPrefix(path, prefix+"/") {
				return true
			}
		}
		return false
	}
	return false
}

// handlePanelAdmins: GET lists (primary first), POST creates. Admin role
// only (enforced in authGate).
func (ws *WebServer) handlePanelAdmins(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = json.NewEncoder(w).Encode(map[string]any{"admins": ws.panelAdminViews()})
	case http.MethodPost:
		var req struct {
			Username        string `json:"username"`
			Password        string `json:"password"`
			Role            string `json:"role"`
			Enabled         *bool  `json:"enabled"`
			CurrentPassword string `json:"current_password"`
			Code            string `json:"code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if !ws.requireSensitiveReauth(w, r, req.CurrentPassword, req.Code) {
			return
		}
		username := strings.TrimSpace(req.Username)
		role := normalizeRole(req.Role)
		if username == "" || len(username) > 64 || strings.ContainsAny(username, " \t/\\") {
			httpx.WriteJSONError(w, http.StatusBadRequest, "username is required (max 64 chars, no spaces)")
			return
		}
		if role == "" {
			httpx.WriteJSONError(w, http.StatusBadRequest, "role must be admin, operator or viewer")
			return
		}
		if username == ws.primaryUsername() {
			httpx.WriteJSONError(w, http.StatusConflict, "that username is the primary admin account")
			return
		}
		if err := crypto.ValidatePasswordStrength(username, req.Password); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		hash, err := crypto.HashPassword(req.Password)
		if err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not hash the password")
			return
		}
		enabled := true
		if req.Enabled != nil {
			enabled = *req.Enabled
		}
		now := time.Now().Unix()
		// Round 14: reload + duplicate check + append + save are
		// one critical section after reauth — two concurrent
		// creates no longer lose one another.
		panelAdminsMu.Lock()
		admins := ws.loadPanelAdmins()
		for _, a := range admins {
			if strings.EqualFold(a.Username, username) {
				panelAdminsMu.Unlock()
				httpx.WriteJSONError(w, http.StatusConflict, "an account with that username already exists")
				return
			}
		}
		admins = append(admins, panelAdmin{
			Username: username, PasswordHash: hash, Role: role,
			Enabled: enabled, CreatedAt: now, UpdatedAt: now,
		})
		saveErr := ws.savePanelAdmins(admins)
		panelAdminsMu.Unlock()
		if saveErr != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the account")
			return
		}
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"admins": ws.panelAdminViews()})
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

// handlePanelAdminItem: PUT/PATCH updates role/enabled/password,
// DELETE removes. The primary account is immutable here.
func (ws *WebServer) handlePanelAdminItem(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	rest := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/admins/"), "/")
	if parts := strings.Split(rest, "/"); len(parts) == 3 && parts[1] == "totp" {
		ws.handlePanelAdminTOTP(w, r, parts[0], parts[2])
		return
	}
	username := rest
	if username == "" {
		httpx.WriteJSONError(w, http.StatusNotFound, "Account not found")
		return
	}
	if username == ws.primaryUsername() {
		httpx.WriteJSONError(w, http.StatusForbidden,
			"the primary admin account cannot be deleted, disabled or demoted here")
		return
	}
	// Round 14: no pre-reauth snapshot. Each mutation reauths
	// first, then reloads the list inside panelAdminsMu — an
	// account deleted/disabled while reauth ran stays gone.
	findAdmin := func(admins []panelAdmin) int {
		for i, a := range admins {
			if a.Username == username {
				return i
			}
		}
		return -1
	}

	switch r.Method {
	case http.MethodDelete:
		var delReq struct {
			CurrentPassword string `json:"current_password"`
			Code            string `json:"code"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&delReq)
		}
		if !ws.requireSensitiveReauth(w, r, delReq.CurrentPassword, delReq.Code) {
			return
		}
		panelAdminsMu.Lock()
		admins := ws.loadPanelAdmins()
		idx := findAdmin(admins)
		if idx < 0 {
			panelAdminsMu.Unlock()
			httpx.WriteJSONError(w, http.StatusNotFound, "Account not found")
			return
		}
		after := append(append([]panelAdmin{}, admins[:idx]...), admins[idx+1:]...)
		if err := guardLastAdmin(admins, after, true); err != nil {
			panelAdminsMu.Unlock()
			httpx.WriteJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		saveErr := ws.savePanelAdmins(after)
		if saveErr == nil && ws.sessions != nil {
			ws.sessions.DeleteForUser(username)
		}
		panelAdminsMu.Unlock()
		if saveErr != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not delete the account")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"admins": ws.panelAdminViews()})
	case http.MethodPut, http.MethodPatch:
		var req struct {
			Role            *string `json:"role"`
			Enabled         *bool   `json:"enabled"`
			Password        *string `json:"password"`
			CurrentPassword string  `json:"current_password"`
			Code            string  `json:"code"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if !ws.requireSensitiveReauth(w, r, req.CurrentPassword, req.Code) {
			return
		}
		role := ""
		if req.Role != nil {
			role = normalizeRole(*req.Role)
			if role == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "role must be admin, operator or viewer")
				return
			}
		}
		passwordChanged := false
		var passwordHash string
		if req.Password != nil && *req.Password != "" {
			if err := crypto.ValidatePasswordStrength(username, *req.Password); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			hash, err := crypto.HashPassword(*req.Password)
			if err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not hash the password")
				return
			}
			passwordHash = hash
			passwordChanged = true
		}
		panelAdminsMu.Lock()
		admins := ws.loadPanelAdmins()
		idx := findAdmin(admins)
		if idx < 0 {
			panelAdminsMu.Unlock()
			httpx.WriteJSONError(w, http.StatusNotFound, "Account not found")
			return
		}
		after := append([]panelAdmin{}, admins...)
		if req.Role != nil {
			after[idx].Role = role
		}
		if req.Enabled != nil {
			after[idx].Enabled = *req.Enabled
		}
		if passwordChanged {
			after[idx].PasswordHash = passwordHash
		}
		if err := guardLastAdmin(admins, after, true); err != nil {
			panelAdminsMu.Unlock()
			httpx.WriteJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		after[idx].UpdatedAt = time.Now().Unix()
		saveErr := ws.savePanelAdmins(after)
		if saveErr == nil && ws.sessions != nil &&
			(passwordChanged || !after[idx].Enabled || after[idx].Role != admins[idx].Role) {
			ws.sessions.DeleteForUser(username)
		}
		panelAdminsMu.Unlock()
		if saveErr != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the account")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"admins": ws.panelAdminViews()})
	default:
		httpx.WriteMethodNotAllowed(w, "PUT, PATCH, DELETE")
	}
}

// panelAdminTOTP returns an additional admin's TOTP secret/enabled.
func (ws *WebServer) panelAdminTOTP(username string) (string, bool) {
	for _, a := range ws.loadPanelAdmins() {
		if a.Username == username {
			return a.TOTPSecret, a.TOTPEnabled && a.TOTPSecret != ""
		}
	}
	return "", false
}

// handlePanelAdminTOTP: POST /api/admins/<username>/totp/<setup|enable|disable>
// Self-service for additional admins (own password reauth; enable
// also needs a code from the pending secret). The primary account
// keeps its existing /api/auth/2fa flow.
func (ws *WebServer) handlePanelAdminTOTP(w http.ResponseWriter, r *http.Request, username, action string) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	identity := ws.sessionIdentity(r)
	if identity.Primary || identity.Username != username {
		httpx.WriteJSONError(w, http.StatusForbidden,
			"two-factor enrollment is self-service for your own account")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	// Password-only reauth here: enable/disable consume the code
	// themselves; requiring it twice would burn the single-use code.
	// Limiter key is the client IP (round 6): RemoteAddr carries
	// the ephemeral port, so every attempt was a fresh key and the
	// block never engaged; and the block is checked BEFORE the
	// password KDF, like every other reauth path.
	key := "reauth:" + netutil.ClientIP(r) + ":" + username
	tracker := ws.reauthTracker()
	if tracker.IsBlocked(key) {
		httpx.WriteJSONError(w, http.StatusTooManyRequests, "Too many failed attempts; try again later")
		return
	}
	if _, found := ws.verifyPanelAdmin(username, req.CurrentPassword); !found {
		tracker.RecordFailure(key)
		httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}
	// Round 14: reload inside the admins lock after reauth, so a
	// delete/disable landing during the password check is not
	// overwritten by the TOTP save.
	panelAdminsMu.Lock()
	defer panelAdminsMu.Unlock()
	admins := ws.loadPanelAdmins()
	idx := -1
	for i, a := range admins {
		if a.Username == username {
			idx = i
		}
	}
	if idx < 0 || !admins[idx].Enabled {
		httpx.WriteJSONError(w, http.StatusNotFound, "Account not found")
		return
	}
	switch action {
	case "setup":
		if admins[idx].TOTPEnabled {
			httpx.WriteJSONError(w, http.StatusBadRequest, "two-factor is already enabled; disable it first")
			return
		}
		secret := auth.GenerateTOTPSecret()
		admins[idx].TOTPPendingSecret = secret
		if err := ws.savePanelAdmins(admins); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the account")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"success": true, "secret": secret,
			"otpauth_uri": auth.OTPAuthURI("WhitePrivateDns", username, secret),
		})
	case "enable":
		code := strings.TrimSpace(req.Code)
		pending := admins[idx].TOTPPendingSecret
		if pending == "" || !auth.ValidateTOTP(pending, code) ||
			!ws.spendTOTP(username, code) {
			tracker.RecordFailure(key)
			httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
			return
		}
		tracker.RecordSuccess(key)
		admins[idx].TOTPSecret = pending
		admins[idx].TOTPPendingSecret = ""
		admins[idx].TOTPEnabled = true
		admins[idx].UpdatedAt = time.Now().Unix()
		if err := ws.savePanelAdmins(admins); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the account")
			return
		}
		if ws.sessions != nil {
			ws.sessions.DeleteForUser(username)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "totp_enabled": true})
	case "disable":
		if admins[idx].TOTPEnabled {
			code := strings.TrimSpace(req.Code)
			if !auth.ValidateTOTP(admins[idx].TOTPSecret, code) ||
				!ws.spendTOTP(username, code) {
				tracker.RecordFailure(key)
				httpx.WriteJSONError(w, http.StatusUnauthorized, "Invalid credentials")
				return
			}
			tracker.RecordSuccess(key)
		}
		admins[idx].TOTPSecret = ""
		admins[idx].TOTPPendingSecret = ""
		admins[idx].TOTPEnabled = false
		admins[idx].UpdatedAt = time.Now().Unix()
		if err := ws.savePanelAdmins(admins); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the account")
			return
		}
		if ws.sessions != nil {
			ws.sessions.DeleteForUser(username)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "totp_enabled": false})
	default:
		httpx.WriteJSONError(w, http.StatusNotFound, "unknown action")
	}
}
