package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"whiteprivatedns/internal/crypto"
	"whiteprivatedns/internal/httpx"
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
}

type panelAdminView struct {
	Username  string `json:"username"`
	Role      string `json:"role"`
	Enabled   bool   `json:"enabled"`
	Primary   bool   `json:"primary"`
	CreatedAt int64  `json:"created_at,omitempty"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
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
	}}
	for _, a := range ws.loadPanelAdmins() {
		views = append(views, panelAdminView{
			Username: a.Username, Role: a.Role, Enabled: a.Enabled,
			CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt,
		})
	}
	return views
}

// verifyPanelAdmin checks an additional account's credentials. The KDF
// runs under the same gate as the primary login, and always runs (a dummy
// verifier for unknown/disabled names) so timing does not enumerate users.
func (ws *WebServer) verifyPanelAdmin(username, password string) (panelAdmin, bool) {
	var found *panelAdmin
	for _, a := range ws.loadPanelAdmins() {
		if a.Username == username {
			copy := a
			found = &copy
			break
		}
	}
	verifier := ""
	if found != nil {
		verifier = found.PasswordHash
	}
	ws.kdfGate <- struct{}{}
	ok := crypto.VerifyPassword(verifier, password)
	<-ws.kdfGate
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
	// Harnesses without a session manager: the historical single admin.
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
		// Logout and the SSE ticket are observation/session mechanics.
		return path == "/api/auth/logout" || path == "/api/auth/sse-ticket"
	case roleOperator:
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			return !secretReadPath(path)
		}
		// Operators run subscribers and policies; everything else that
		// mutates (settings, admins, backup, update, TLS, API
		// keys, credentials) is admin-only.
		for _, prefix := range []string{
			"/api/clients", "/api/policies", "/api/cache/flush", "/api/server/restart",
			"/api/auth/logout", "/api/auth/sse-ticket", "/api/access/mode",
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
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role"`
			Enabled  *bool  `json:"enabled"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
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
		admins := ws.loadPanelAdmins()
		for _, a := range admins {
			if a.Username == username {
				httpx.WriteJSONError(w, http.StatusConflict, "an account with that username already exists")
				return
			}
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
		admins = append(admins, panelAdmin{
			Username: username, PasswordHash: hash, Role: role,
			Enabled: enabled, CreatedAt: now, UpdatedAt: now,
		})
		if err := ws.savePanelAdmins(admins); err != nil {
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
	username := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/admins/"), "/")
	if username == "" {
		httpx.WriteJSONError(w, http.StatusNotFound, "Account not found")
		return
	}
	if username == ws.primaryUsername() {
		httpx.WriteJSONError(w, http.StatusForbidden,
			"the primary admin account cannot be deleted, disabled or demoted here")
		return
	}
	admins := ws.loadPanelAdmins()
	idx := -1
	for i, a := range admins {
		if a.Username == username {
			idx = i
			break
		}
	}
	if idx < 0 {
		httpx.WriteJSONError(w, http.StatusNotFound, "Account not found")
		return
	}

	switch r.Method {
	case http.MethodDelete:
		after := append(append([]panelAdmin{}, admins[:idx]...), admins[idx+1:]...)
		if err := guardLastAdmin(admins, after, true); err != nil {
			httpx.WriteJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		if err := ws.savePanelAdmins(after); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not delete the account")
			return
		}
		if ws.sessions != nil {
			ws.sessions.DeleteForUser(username)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"admins": ws.panelAdminViews()})
	case http.MethodPut, http.MethodPatch:
		var req struct {
			Role     *string `json:"role"`
			Enabled  *bool   `json:"enabled"`
			Password *string `json:"password"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		after := append([]panelAdmin{}, admins...)
		if req.Role != nil {
			role := normalizeRole(*req.Role)
			if role == "" {
				httpx.WriteJSONError(w, http.StatusBadRequest, "role must be admin, operator or viewer")
				return
			}
			after[idx].Role = role
		}
		if req.Enabled != nil {
			after[idx].Enabled = *req.Enabled
		}
		passwordChanged := false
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
			after[idx].PasswordHash = hash
			passwordChanged = true
		}
		if err := guardLastAdmin(admins, after, true); err != nil {
			httpx.WriteJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		after[idx].UpdatedAt = time.Now().Unix()
		if err := ws.savePanelAdmins(after); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save the account")
			return
		}
		if ws.sessions != nil && (passwordChanged || !after[idx].Enabled || after[idx].Role != admins[idx].Role) {
			ws.sessions.DeleteForUser(username)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"admins": ws.panelAdminViews()})
	default:
		httpx.WriteMethodNotAllowed(w, "PUT, PATCH, DELETE")
	}
}
