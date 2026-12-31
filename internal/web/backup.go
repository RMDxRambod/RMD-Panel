package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"whiteprivatedns/internal/httpx"
	"whiteprivatedns/internal/service"
)

// Panel backup / restore (generic wording only) and the dedicated
// Telegram backup bot. Archives are passphrase-encrypted
// (service.BuildBackupArchive); tokens never appear in responses, file
// names, captions or errors.

const backupBotSettingKey = "backup_bot"

type backupBotSettings struct {
	Enabled       bool   `json:"enabled"`
	Token         string `json:"token,omitempty"` // encrypted at rest; never returned
	Recipient     string `json:"recipient,omitempty"`
	IntervalHours int    `json:"interval_hours,omitempty"`
	Passphrase    string `json:"passphrase,omitempty"` // encrypted at rest; never returned
	LastAt        int64  `json:"last_at,omitempty"`
	LastOK        bool   `json:"last_ok,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	NextRunAt     int64  `json:"next_run_at,omitempty"`
}

type backupBotView struct {
	Enabled     bool   `json:"enabled"`
	HasToken    bool   `json:"has_token"`
	TokenMasked string `json:"token_masked,omitempty"`
	// Recipient is the effective destination (manager by default);
	// RecipientOverride is the advanced value actually stored.
	Recipient         string `json:"recipient,omitempty"`
	RecipientOverride string `json:"recipient_override,omitempty"`
	ManagerConnected  bool   `json:"manager_connected"`
	IntervalHours     int    `json:"interval_hours"`
	HasPassphrase     bool   `json:"has_passphrase"`
	LastAt            int64  `json:"last_at,omitempty"`
	LastOK            bool   `json:"last_ok"`
	LastError         string `json:"last_error,omitempty"`
	NextRunAt         int64  `json:"next_run_at,omitempty"`
}

func (ws *WebServer) loadBackupBot() backupBotSettings {
	var b backupBotSettings
	if ws.db != nil {
		_ = ws.db.GetSetting(backupBotSettingKey, &b)
	}
	if b.IntervalHours <= 0 {
		b.IntervalHours = 24
	}
	return b
}

// backupRecipient is the effective backup destination: the advanced
// override if set, else the connected Telegram manager.
func (ws *WebServer) backupRecipient(b backupBotSettings) string {
	if b.Recipient != "" {
		return b.Recipient
	}
	return ws.loadMasterSalesBot().AdminID
}

func (ws *WebServer) backupBotViewOf(b backupBotSettings) backupBotView {
	manager := ws.loadMasterSalesBot().AdminID
	override := b.Recipient
	if override == manager {
		override = ""
	}
	return backupBotView{
		Enabled: b.Enabled, HasToken: b.Token != "",
		TokenMasked: maskBotToken(b.Token),
		Recipient:   ws.backupRecipient(b), RecipientOverride: override,
		ManagerConnected: manager != "",
		IntervalHours:    b.IntervalHours, HasPassphrase: b.Passphrase != "",
		LastAt: b.LastAt, LastOK: b.LastOK, LastError: b.LastError,
		NextRunAt: b.NextRunAt,
	}
}

// handleBackupExport: POST {passphrase} -> encrypted archive download.
func (ws *WebServer) handleBackupExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		Passphrase      string `json:"passphrase"`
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
	archive, err := service.BuildBackupArchive(ws.db, req.Passphrase)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := "rmd-panel-backup-" + time.Now().Format("20060102-1504") + ".enc"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(archive)
}

// handleBackupRestore: POST {passphrase, archive} where archive is the
// envelope JSON (object or string). Generic restore wording only.
func (ws *WebServer) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		Passphrase      string          `json:"passphrase"`
		Archive         json.RawMessage `json:"archive"`
		CurrentPassword string          `json:"current_password"`
		Code            string          `json:"code"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, service.MaxBackupArchiveBytes+(8<<20))).Decode(&req); err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return
	}
	if !ws.requireSensitiveReauth(w, r, req.CurrentPassword, req.Code) {
		return
	}
	archive := []byte(req.Archive)
	var asString string
	if json.Unmarshal(req.Archive, &asString) == nil {
		archive = []byte(asString)
	}
	result, err := service.RestoreBackupArchive(ws.db, archive, req.Passphrase)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Round 60: restore can replace credentials/roles; every
	// pre-restore session must die, restart_required or not.
	if ws.sessions != nil {
		ws.sessions.DeleteAll()
	}
	if ws.clients != nil {
		ws.clients.Reload()
	}
	ws.reloadPoliciesIntoMatcher()
	if ws.cache != nil {
		ws.cache.Flush()
	}
	_ = ws.flushAllGatewayCachesErr(time.Now().Unix())
	_ = json.NewEncoder(w).Encode(result)
}

// --- pre-restore snapshots (round 7) ---------------------------------------
//
// Every restore first stores a snapshot of the pre-restore state.
// They are listed here with id/time, downloadable, restorable, and
// kept until the operator confirms (dismisses) each one.

func (ws *WebServer) handleBackupSnapshots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		httpx.WriteMethodNotAllowed(w, "GET, HEAD")
		return
	}
	count, totalBytes := service.PreRestoreSnapshotDiskUsage(ws.db)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"snapshots":          service.ListPreRestoreSnapshots(ws.db),
		"snapshot_count":     count,
		"snapshot_bytes":     totalBytes,
		"snapshot_max":       service.MaxPreRestoreSnapshots,
		"snapshot_max_bytes": service.MaxPreRestoreSnapshotBytes,
	})
}

type backupSnapshotRequest struct {
	ID              string `json:"id"`
	Passphrase      string `json:"passphrase"`
	CurrentPassword string `json:"current_password"`
	Code            string `json:"code"`
}

func (ws *WebServer) decodeSnapshotRequest(w http.ResponseWriter, r *http.Request) (backupSnapshotRequest, bool) {
	var req backupSnapshotRequest
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return req, false
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req); err != nil || req.ID == "" {
		httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
		return req, false
	}
	if !ws.requireSensitiveReauth(w, r, req.CurrentPassword, req.Code) {
		return req, false
	}
	return req, true
}

func (ws *WebServer) handleBackupSnapshotDownload(w http.ResponseWriter, r *http.Request) {
	req, ok := ws.decodeSnapshotRequest(w, r)
	if !ok {
		return
	}
	archive, info, err := service.PreRestoreSnapshotArchive(ws.db, req.ID)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	name := "rmd-pre-restore-" + info.ID + ".enc"
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, _ = w.Write(archive)
}

func (ws *WebServer) handleBackupSnapshotRestore(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	req, ok := ws.decodeSnapshotRequest(w, r)
	if !ok {
		return
	}
	result, err := service.RestorePreRestoreSnapshot(ws.db, req.ID, req.Passphrase)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	// Round 60: restore can replace credentials/roles; every
	// pre-restore session must die, restart_required or not.
	if ws.sessions != nil {
		ws.sessions.DeleteAll()
	}
	if ws.clients != nil {
		ws.clients.Reload()
	}
	ws.reloadPoliciesIntoMatcher()
	if ws.cache != nil {
		ws.cache.Flush()
	}
	_ = ws.flushAllGatewayCachesErr(time.Now().Unix())
	_ = json.NewEncoder(w).Encode(result)
}

func (ws *WebServer) handleBackupSnapshotConfirm(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	req, ok := ws.decodeSnapshotRequest(w, r)
	if !ok {
		return
	}
	if err := service.ConfirmPreRestoreSnapshot(ws.db, req.ID); err != nil {
		httpx.WriteJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	count, totalBytes := service.PreRestoreSnapshotDiskUsage(ws.db)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"confirmed":      true,
		"snapshots":      service.ListPreRestoreSnapshots(ws.db),
		"snapshot_count": count,
		"snapshot_bytes": totalBytes,
	})
}

// handleBackupBotSettings: GET masked view, POST saves (empty token /
// passphrase keep the stored ones; clear_* removes them).
func (ws *WebServer) handleBackupBotSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = json.NewEncoder(w).Encode(ws.backupBotViewOf(ws.loadBackupBot()))
	case http.MethodPost:
		var req struct {
			Enabled         bool    `json:"enabled"`
			Token           string  `json:"token"`
			ClearToken      bool    `json:"clear_token"`
			Recipient       *string `json:"recipient"`
			IntervalHours   int     `json:"interval_hours"`
			Passphrase      string  `json:"passphrase"`
			ClearPassphrase bool    `json:"clear_passphrase"`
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
		b := ws.loadBackupBot()
		b.Enabled = req.Enabled
		if req.Recipient != nil {
			b.Recipient = strings.TrimSpace(*req.Recipient)
		}
		if b.Recipient != "" && !telegramIDRe.MatchString(b.Recipient) {
			httpx.WriteJSONError(w, http.StatusBadRequest, "recipient must be a numeric Telegram chat id")
			return
		}
		if req.IntervalHours != 0 {
			if req.IntervalHours < 1 || req.IntervalHours > 24*30 {
				httpx.WriteJSONError(w, http.StatusBadRequest, "interval_hours must be between 1 and 720")
				return
			}
			b.IntervalHours = req.IntervalHours
		}
		if req.ClearToken {
			b.Token = ""
		} else if token := strings.TrimSpace(req.Token); token != "" {
			if !botTokenRe.MatchString(token) {
				httpx.WriteJSONError(w, http.StatusBadRequest, "Bot token format is invalid")
				return
			}
			b.Token = token
		}
		if req.ClearPassphrase {
			b.Passphrase = ""
		} else if req.Passphrase != "" {
			if err := service.ValidateBackupPassphrase(req.Passphrase); err != nil {
				httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			b.Passphrase = req.Passphrase
		}
		if b.Enabled && (b.Token == "" || ws.backupRecipient(b) == "" || b.Passphrase == "") {
			httpx.WriteJSONError(w, http.StatusBadRequest,
				"token, passphrase and a connected Telegram manager (or backup override) are required before enabling scheduled backups")
			return
		}
		if b.Enabled {
			b.NextRunAt = time.Now().Add(time.Duration(b.IntervalHours) * time.Hour).Unix()
		}
		if err := ws.db.SetSetting(backupBotSettingKey, b); err != nil {
			httpx.WriteJSONError(w, http.StatusInternalServerError, "Could not save backup settings")
			return
		}
		_ = json.NewEncoder(w).Encode(ws.backupBotViewOf(b))
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST")
	}
}

// sendBackupDocument builds the encrypted archive and sends it via the
// backup bot. Errors are sanitised: the token never appears in them.
func (ws *WebServer) sendBackupDocument(ctx context.Context) error {
	// Hard bound inside the function (round 7): callers passed
	// unbounded contexts and DefaultClient had no timeout, so a
	// hung Telegram connection hung the backup (and, from the bot,
	// salesBotMu) forever.
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	b := ws.loadBackupBot()
	recipient := ws.backupRecipient(b)
	if b.Token == "" || recipient == "" || b.Passphrase == "" {
		return fmt.Errorf("backup bot is not configured (token, passphrase, connected manager)")
	}
	archive, err := service.BuildBackupArchive(ws.db, b.Passphrase)
	if err != nil {
		return err
	}
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("chat_id", recipient)
	_ = mw.WriteField("caption", "بکاپ رمزگذاری‌شدهٔ RMD PANEL — "+formatDateTimeTehran(time.Now(), true)+" (تهران)")
	part, err := mw.CreateFormFile("document",
		"rmd-panel-backup-"+time.Now().Format("20060102-1504")+".enc")
	if err != nil {
		return err
	}
	if _, err := part.Write(archive); err != nil {
		return err
	}
	if err := mw.Close(); err != nil {
		return err
	}
	base := ws.telegramAPIBase
	if base == "" {
		base = "https://api.telegram.org"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(base, "/")+"/bot"+b.Token+"/sendDocument", &body)
	if err != nil {
		return fmt.Errorf("could not build the Telegram request")
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	client := ws.telegramHTTPClient
	if client == nil {
		client = &http.Client{Timeout: 90 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("Telegram request failed")
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var answer struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.Unmarshal(raw, &answer)
	if resp.StatusCode != http.StatusOK || !answer.OK {
		desc := strings.ReplaceAll(answer.Description, b.Token, "•••")
		if desc == "" {
			desc = resp.Status
		}
		return fmt.Errorf("Telegram sendDocument failed: %s", desc)
	}
	return nil
}

// backupSendInFlight dedupes bot-triggered backups.
var backupSendInFlight atomic.Bool

// backupConfigured reports whether a backup can run at all (the
// synchronous check the bot does before going async).
func (ws *WebServer) backupConfigured() bool {
	b := ws.loadBackupBot()
	return b.Token != "" && ws.backupRecipient(b) != "" && b.Passphrase != ""
}

func (ws *WebServer) recordBackupResult(err error) {
	b := ws.loadBackupBot()
	b.LastAt = time.Now().Unix()
	b.LastOK = err == nil
	b.LastError = ""
	if err != nil {
		b.LastError = strings.ReplaceAll(err.Error(), b.Token, "•••")
	}
	if b.Enabled && b.IntervalHours > 0 {
		b.NextRunAt = time.Now().Add(time.Duration(b.IntervalHours) * time.Hour).Unix()
	}
	_ = ws.db.SetSetting(backupBotSettingKey, b)
}

// handleBackupBotSend sends one backup now.
func (ws *WebServer) handleBackupBotSend(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		httpx.WriteMethodNotAllowed(w, "POST")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&req)
	}
	if !ws.requireSensitiveReauth(w, r, req.CurrentPassword, req.Code) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	err := ws.sendBackupDocument(ctx)
	ws.recordBackupResult(err)
	if err != nil {
		httpx.WriteJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	_ = json.NewEncoder(w).Encode(ws.backupBotViewOf(ws.loadBackupBot()))
}

// runBackupScheduler is the internal schedule loop (started by Start).
func (ws *WebServer) runBackupScheduler(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			func(now time.Time) {
				defer func() {
					if rec := recover(); rec != nil {
						log.Printf("[Backup] scheduler panic recovered: %v", rec)
					}
				}()
				ws.backupSchedulerTick(ctx, now)
			}(now)
		}
	}
}

func (ws *WebServer) backupSchedulerTick(ctx context.Context, now time.Time) {
	b := ws.loadBackupBot()
	if !b.Enabled || b.NextRunAt == 0 || now.Unix() < b.NextRunAt {
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	err := ws.sendBackupDocument(sendCtx)
	cancel()
	ws.recordBackupResult(err)
}
