package web

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"time"

	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/netutil"
	"whiteprivatedns/internal/update"
)

// SetUpdater attaches the release checker. Without it the update routes answer
// 404, so an install that disabled update checks shows no update UI at all.
func (ws *WebServer) SetUpdater(u *update.Checker) { ws.updater = u }

type updateView struct {
	update.Status
	CanApply   bool   `json:"can_apply"`
	BlockedWhy string `json:"blocked_reason,omitempty"`
	InProgress bool   `json:"in_progress"`
	// Operation is the running update/rollback (action, tag,
	// phase, heartbeat) so a manual click sees WHAT is
	// running instead of a bare in-progress flag (round 48).
	Operation *update.OperationStatus `json:"operation,omitempty"`
}

func (ws *WebServer) updateView() updateView {
	why := ws.updater.CanApply()
	op, active := ws.updater.Operation()
	view := updateView{
		Status:     ws.updater.Status(),
		CanApply:   why == "",
		BlockedWhy: why,
		InProgress: active,
	}
	if active {
		view.Operation = &op
	}
	return view
}

// handleUpdateStatus serves the last check result. POST forces a fresh check.
func (ws *WebServer) handleUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if ws.updater == nil {
		httpx.WriteJSONError(w, http.StatusNotFound, "Update checks are disabled")
		return
	}
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		_, _ = ws.updater.Check(ctx) // the failure is recorded in the status
	default:
		httpx.WriteMethodNotAllowed(w, "GET, POST")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(ws.updateView())
}

// handleUpdateApply starts the updater. It runs a downloaded script as root, so
// it is gated like every other credential-grade action: current password, and
// the single-use second factor when 2FA is on.
func (ws *WebServer) handleUpdateApply(w http.ResponseWriter, r *http.Request) {
	if ws.updater == nil {
		httpx.WriteJSONError(w, http.StatusNotFound, "Update checks are disabled")
		return
	}
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		Version         string `json:"version"`
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	if !ws.requireSensitiveReauth(w, r, req.CurrentPassword, req.Code) {
		log.Printf("[Update] Rejected update request from %s: reauth failed", netutil.ClientIP(r))
		return
	}
	// Detached from the request: the updater outlives this handler, and the
	// download must not be cut short if the browser disconnects.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 12*time.Minute) // round 54: >= download budget (2 files x 5m)
	defer cancel()
	if err := ws.updater.Apply(ctx, req.Version); err != nil {
		log.Printf("[Update] Could not start update to %q: %v", req.Version, err)
		status := http.StatusBadRequest
		if errors.Is(err, update.ErrInProgress) {
			status = http.StatusConflict
		}
		httpx.WriteJSONError(w, status, err.Error())
		return
	}
	log.Printf("[Update] Update to %s started by %s", req.Version, netutil.ClientIP(r))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "target": req.Version})
}

// --- update settings: automatic by default, manual on request -----------

const updateSettingsKey = "update_settings"

type updateSettings struct {
	AutoUpdate *bool `json:"auto_update,omitempty"`
}

// autoUpdateEnabled defaults to true (automatic updates with rollback);
// the operator may switch to manual.
func (ws *WebServer) autoUpdateEnabled() bool {
	var s updateSettings
	if ws.db != nil {
		if err := ws.db.GetSetting(updateSettingsKey, &s); err != nil {
			// Unreadable update settings must not read as
			// "automatic updates on": fail closed to manual
			// until the record is repaired. The corrupt record
			// itself is preserved (SetSetting refuses to
			// overwrite it).
			log.Printf("[Update] update settings unreadable, automatic updates paused: %v", err)
			return false
		}
	}
	return s.AutoUpdate == nil || *s.AutoUpdate
}

type updateSettingsView struct {
	AutoUpdate        bool   `json:"auto_update"`
	RollbackAvailable bool   `json:"rollback_available"`
	PreviousVersion   string `json:"previous_version,omitempty"`
	TargetVersion     string `json:"target_version,omitempty"`
	UpdateHealthy     bool   `json:"update_healthy"`
}

func (ws *WebServer) updateSettingsView() updateSettingsView {
	view := updateSettingsView{
		AutoUpdate: ws.autoUpdateEnabled(),
	}
	if ws.updater != nil {
		st := ws.updater.LoadState()
		view.RollbackAvailable = ws.updater.RollbackAvailable()
		view.PreviousVersion = st.PreviousVersion
		view.TargetVersion = st.TargetVersion
		view.UpdateHealthy = st.Healthy
	}
	return view
}

func (ws *WebServer) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = json.NewEncoder(w).Encode(ws.updateSettingsView())
	case http.MethodPost:
		var req struct {
			AutoUpdate *bool `json:"auto_update"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		if req.AutoUpdate != nil {
			if err := ws.db.SetSetting(updateSettingsKey,
				updateSettings{AutoUpdate: req.AutoUpdate}); err != nil {
				httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save update settings")
				return
			}
		}
		_ = json.NewEncoder(w).Encode(ws.updateSettingsView())
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

// handleUpdateRollback restores the previous version. Same gate as apply:
// current password, second factor when enrolled.
func (ws *WebServer) handleUpdateRollback(w http.ResponseWriter, r *http.Request) {
	if ws.updater == nil {
		httpx.WriteJSONError(w, http.StatusNotFound, "Update checks are disabled")
		return
	}
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req)
	if !ws.requireSensitiveReauth(w, r, req.CurrentPassword, req.Code) {
		return
	}
	if err := ws.updater.Rollback(); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, update.ErrInProgress) {
			status = http.StatusConflict
		}
		httpx.WriteJSONError(w, status, err.Error())
		return
	}
	log.Printf("[Update] Rollback started by %s", netutil.ClientIP(r))
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true})
}

// runAutoUpdate is the automatic-update loop: check periodically and
// apply when a newer release exists and auto mode is on. Manual mode
// only checks.
func (ws *WebServer) runAutoUpdate(ctx context.Context) {
	if ws.updater == nil {
		return
	}
	// Health confirmation / automatic rollback decision for the update
	// that brought this process up. Healthy is only marked when this
	// process is the target version; otherwise (failed update, old
	// binary back up) a watcher waits out the health window and rolls
	// back, instead of the decision being made once at boot.
	st := ws.updater.LoadState()
	if st.TargetVersion != "" && !st.Healthy && !st.RolledBack {
		// Real health, not just "process started": the target
		// version must stay up through a soak window with the
		// web stack serving before it is marked healthy. A
		// binary that crashes 10s after boot used to be marked
		// healthy at second 0 and never rolled back.
		go ws.watchUpdateHealth(ctx)
	}
	ticker := time.NewTicker(6 * time.Hour)
	defer ticker.Stop()
	check := func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[Update] scheduler panic recovered: %v", rec)
			}
		}()
		cctx, cancel := context.WithTimeout(ctx, time.Minute)
		status, err := ws.updater.Check(cctx)
		cancel()
		if err != nil || !status.Available || !ws.autoUpdateEnabled() {
			return
		}
		if ws.updater.AutoUpdateBlocked(status.Latest) {
			// This release already failed health and was rolled
			// back (or its rollback is still pending): re-applying
			// it automatically is the install/rollback loop.
			log.Printf("[Update] Automatic update to %s skipped: that version previously failed and was rolled back", status.Latest)
			return
		}
		actx, cancel := context.WithTimeout(ctx, 12*time.Minute) // round 54: >= download budget
		defer cancel()
		if err := ws.updater.Apply(actx, status.Latest); err != nil {
			log.Printf("[Update] Automatic update to %s could not start: %v", status.Latest, err)
		} else {
			log.Printf("[Update] Automatic update to %s started", status.Latest)
		}
	}
	check()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			check()
		}
	}
}

// watchUpdateHealth polls the pending-update state until it resolves:
// healthy (target came up), rolled back, or the health window passes
// with the wrong version running, which triggers the rollback.
func (ws *WebServer) watchUpdateHealth(ctx context.Context) {
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("[Update] health watcher panic recovered: %v", rec)
		}
	}()
	// Soak: target version must survive 90s of serving first.
	soak := time.NewTimer(90 * time.Second)
	select {
	case <-ctx.Done():
		soak.Stop()
		return
	case <-soak.C:
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		st := ws.updater.LoadState()
		if st.TargetVersion == "" || st.Healthy || st.RolledBack {
			return
		}
		if ws.updater.CurrentVersion() == st.TargetVersion ||
			(st.RollbackStartedAt > 0 && ws.updater.CurrentVersion() == st.PreviousVersion) {
			ws.updater.MarkHealthy()
			return
		}
		if update.DecideRollback(st, time.Now()) {
			log.Printf("[Update] Update to %s never became healthy; rolling back", st.TargetVersion)
			if err := ws.updater.Rollback(); err != nil {
				log.Printf("[Update] Automatic rollback failed: %v", err)
			}
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
