package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Panel-requested reinstall (نصب مجدد نود از داخل پنل), node side.
//
// Contract (both panels speak exactly this):
//
//	panel -> node (heartbeat response):
//	  "reinstall": {"id":"<uuid>","new_token":true|false,
//	                "requested_at":<unix>,"expires_at":<unix>}
//	node -> panel (heartbeat request):
//	  "reinstall_status": {"id":"<same id>",
//	                       "state":"running|succeeded|failed|rolled_back",
//	                       "message":"<short Persian>","updated_at":<unix>}
//
// The running agent is an unprivileged service user and never
// reinstalls itself. It dedupes the directive by id in a persistent
// per-connection state file, reports running, and drops a request
// file in the instance data dir. The root-owned helper (the same
// staged-update helper/path unit, extended) picks the request up,
// verifies the installed binary against the root checksum record
// and runs this binary's apply-reinstall-request command as root,
// which downloads the official installer and runs the real
// `reinstall --yes` (plus --new-token scoped to the requesting
// connection) — preflight, identity preservation, health check and
// full rollback are the installer's, unchanged. The outcome lands
// in a result file the agent adopts and reports; if the helper or
// installer is unavailable the report is an honest failed, never a
// fake success. No token material ever appears in the state,
// request or result files, in logs, or in the reported message.

type ReinstallDirective struct {
	ID          string `json:"id"`
	NewToken    bool   `json:"new_token"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

type ReinstallStatus struct {
	ID        string `json:"id"`
	State     string `json:"state"` // running|succeeded|failed|rolled_back
	Message   string `json:"message"`
	UpdatedAt int64  `json:"updated_at"`
}

// reinstallState is the persistent dedupe + report record for the
// latest directive this connection accepted. The same id is never
// executed twice, across restarts and across the reinstall itself
// (the state file lives in the connection data dir the installer
// preserves and snapshots for rollback).
type reinstallState struct {
	ID          string `json:"id"`
	NewToken    bool   `json:"new_token"`
	State       string `json:"state"`
	Message     string `json:"message"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
	StartedAt   int64  `json:"started_at"`
	UpdatedAt   int64  `json:"updated_at"`
}

// reinstallRequest is the file the agent hands to the root helper.
// Connection is the panels[] name that asked ("" = legacy single
// connection); a fresh token is minted for that connection only,
// never for another customer's connection on the same gateway.
type reinstallRequest struct {
	ID          string `json:"id"`
	NewToken    bool   `json:"new_token"`
	Connection  string `json:"connection"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

type reinstallResult struct {
	ID         string `json:"id"`
	Connection string `json:"connection"`
	State      string `json:"state"` // succeeded|failed|rolled_back
	Message    string `json:"message"`
	UpdatedAt  int64  `json:"updated_at"`
}

const (
	// A request the root helper has not even claimed within this
	// window means the helper/path unit on this server does not
	// know panel reinstall yet (installed by an older installer):
	// honest failed instead of running forever. The helper's own
	// instance-lock wait is 240s, well inside this.
	reinstallUnclaimedTimeout = 10 * time.Minute
	// A claimed reinstall with no result after this long is
	// reported failed/unknown rather than running forever.
	// Round 18: covers the whole helper unit window
	// (TimeoutStartSec 2400s incl. flock + installer download +
	// run + TERM rollback grace) plus its TimeoutStopSec tail,
	// so the agent never declares unknown while a rollback the
	// budget paid for is still finishing.
	reinstallRunningTimeout = 55 * time.Minute
)

var reinstallIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$`)

func (c *InstanceConfig) reinstallStatePath() string {
	return filepath.Join(c.DataDir, "reinstall-state.json")
}

func (c *InstanceConfig) reinstallRequestPath() string {
	return filepath.Join(c.DataDir, "reinstall-request.json")
}

func (c *InstanceConfig) reinstallProcessingPath() string {
	return filepath.Join(c.DataDir, "reinstall-request.json.processing")
}

func (c *InstanceConfig) reinstallResultPath() string {
	return filepath.Join(c.DataDir, "reinstall-result.json")
}

// reinstallResultPathFor is the per-connection result slot
// (round 17): on a shared gateway one shared result file meant
// customer B's finished reinstall overwrote customer A's
// not-yet-adopted result, and A was later told "failed/unknown"
// for a reinstall that had succeeded. The legacy single slot
// stays for the unnamed connection and for adopting a result an
// older applier wrote there.
func (c *InstanceConfig) reinstallResultPathFor(connection string) string {
	if connection == "" || !instanceIDPattern.MatchString(connection) {
		return c.reinstallResultPath()
	}
	return filepath.Join(c.DataDir, "reinstall-result-"+connection+".json")
}

func (c *InstanceConfig) reinstallCooldownPath() string {
	return filepath.Join(c.DataDir, "reinstall-cooldown.json")
}

// reinstallCooldown is the instance-wide last-executed record
// the root applier writes when the installer actually ran.
type reinstallCooldown struct {
	Connection string `json:"connection"`
	ID         string `json:"id"`
	FinishedAt int64  `json:"finished_at"`
}

// Shared-gateway reinstall cooldown (round 17): one customer's
// panel reinstall restarts the whole shared instance, so another
// customer's request right after it is refused for this long.
// The same connection may retry its own reinstall immediately,
// and a dedicated (single-panel) node is not cooled down — its
// owner disrupts only themselves.
const reinstallSharedCooldown = time.Hour

func loadReinstallState(path string) (*reinstallState, error) {
	raw, err := readStateFileBounded(path, 64<<10)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st reinstallState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("reinstall state is corrupt: %w", err)
	}
	if !reinstallIDPattern.MatchString(st.ID) {
		return nil, fmt.Errorf("reinstall state has an invalid id")
	}
	switch st.State {
	case "running", "succeeded", "failed", "rolled_back":
	default:
		return nil, fmt.Errorf("reinstall state has an invalid state %q", st.State)
	}
	return &st, nil
}

func saveReinstallState(path string, st *reinstallState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

// reinstallStatusFor returns the status this connection reports in
// its heartbeat, adopting a finished result file and expiring a
// stuck running state honestly. Nil when no directive was ever
// accepted (the field is then omitted).
func (a *Agent) reinstallStatusFor(conn *panelConnection) *ReinstallStatus {
	a.mu.Lock()
	transient := conn.reinstallTransient
	conn.reinstallTransient = nil
	a.mu.Unlock()
	if transient != nil {
		return transient
	}
	st, err := loadReinstallState(conn.cfg.reinstallStatePath())
	if err != nil {
		log.Printf("[Node] panel %s: %v", conn.label(), err)
		return nil
	}
	if st == nil {
		return nil
	}
	if st.State == "running" {
		if adopted := a.adoptReinstallResult(conn, st); adopted != nil {
			st = adopted
		} else if failed := a.expireStuckReinstall(conn, st); failed != nil {
			st = failed
		}
	}
	return &ReinstallStatus{
		ID: st.ID, State: st.State, Message: st.Message,
		UpdatedAt: st.UpdatedAt,
	}
}

// adoptReinstallResult folds the root helper's result file into
// the connection state when it matches this request. The result
// file is removed after adoption; another connection's result is
// left for that connection.
func (a *Agent) adoptReinstallResult(conn *panelConnection, st *reinstallState) *reinstallState {
	// This connection's own slot first, then the legacy shared
	// slot (a result an older applier wrote there is adopted
	// only when it names this connection and request).
	paths := []string{a.cfg.reinstallResultPathFor(conn.name)}
	if legacy := a.cfg.reinstallResultPath(); legacy != paths[0] {
		paths = append(paths, legacy)
	}
	var path string
	var res reinstallResult
	for _, candidate := range paths {
		raw, err := readStateFileBounded(candidate, 64<<10)
		if err != nil {
			continue
		}
		var parsed reinstallResult
		if err := json.Unmarshal(raw, &parsed); err != nil {
			continue
		}
		if parsed.ID != st.ID || parsed.Connection != conn.name {
			continue
		}
		path, res = candidate, parsed
		break
	}
	if path == "" {
		return nil
	}
	switch res.State {
	case "succeeded", "failed", "rolled_back":
	default:
		return nil
	}
	next := *st
	next.State = res.State
	next.Message = res.Message
	next.UpdatedAt = time.Now().Unix()
	if res.UpdatedAt > 0 {
		next.UpdatedAt = res.UpdatedAt
	}
	if err := saveReinstallState(conn.cfg.reinstallStatePath(), &next); err != nil {
		log.Printf("[Node] panel %s: saving reinstall result failed: %v", conn.label(), err)
		return nil
	}
	_ = os.Remove(path)
	_ = syncDir(a.cfg.DataDir)
	log.Printf("[Node] panel %s: reinstall %s: %s", conn.label(), next.ID, next.State)
	return &next
}

// expireStuckReinstall turns a running state with no outcome into
// an honest failed: unclaimed request = helper unavailable on this
// server; claimed but resultless past the deadline = unknown.
func (a *Agent) expireStuckReinstall(conn *panelConnection, st *reinstallState) *reinstallState {
	now := time.Now().Unix()
	started := st.StartedAt
	if started <= 0 {
		started = st.UpdatedAt
	}
	_, reqErr := os.Lstat(a.cfg.reinstallRequestPath())
	_, procErr := os.Lstat(a.cfg.reinstallProcessingPath())
	claimed := procErr == nil
	// Round 17: an unclaimed request queued behind a MANUAL
	// installer/update operation (the instance lock is held, the
	// helper is flock-waiting) is not an old helper — the old
	// 10-minute expiry misdiagnosed it, deleted the request and
	// told the panel to reinstall by hand. While the lock is
	// held, defer expiry up to a hard cap (manual op + this
	// reinstall back to back); past the cap the outcome is
	// honestly unknown. The same deferral covers a claimed
	// reinstall still genuinely running under the lock.
	lockHeld := now-started > int64(reinstallUnclaimedTimeout.Seconds()) &&
		a.instanceOperationLockHeld()
	if lockHeld && now-started <= int64((2*reinstallRunningTimeout).Seconds()) {
		return nil
	}
	var message string
	switch {
	case !claimed && reqErr == nil && lockHeld:
		message = "نصب مجدد در صف عملیات دیگری روی سرور نود بیش از مهلت مقرر ماند و شروع نشد؛ وضعیت نود را بررسی کنید و دوباره از پنل درخواست بدهید."
	case !claimed && reqErr == nil && now-started > int64(reinstallUnclaimedTimeout.Seconds()):
		message = "نصب مجدد شروع نشد: helper نصب مجدد روی این سرور در دسترس نیست یا درخواست را برنداشت؛ نصاب نود را یک بار دستی به‌روز کنید و دوباره از پنل درخواست بدهید."
	case !claimed && reqErr != nil && now-started > int64(reinstallUnclaimedTimeout.Seconds()):
		message = "نتیجهٔ نصب مجدد از helper سرور نود نرسید و وضعیت آن نامشخص است؛ وضعیت نود را بررسی کنید و در صورت نیاز دوباره درخواست بدهید."
	case now-started > int64(reinstallRunningTimeout.Seconds()):
		message = "نصب مجدد در مهلت مقرر تمام نشد و نتیجهٔ آن نامشخص است؛ وضعیت نود را بررسی کنید و در صورت نیاز دوباره درخواست بدهید."
	default:
		return nil
	}
	next := *st
	next.State = "failed"
	next.Message = message
	next.UpdatedAt = now
	if err := saveReinstallState(conn.cfg.reinstallStatePath(), &next); err != nil {
		log.Printf("[Node] panel %s: saving reinstall failure failed: %v", conn.label(), err)
		return nil
	}
	// Drop our own unclaimed request so a helper that appears
	// later cannot execute a request already reported failed.
	if raw, err := readStateFileBounded(a.cfg.reinstallRequestPath(), 64<<10); err == nil {
		var req reinstallRequest
		if json.Unmarshal(raw, &req) == nil && req.ID == st.ID {
			_ = os.Remove(a.cfg.reinstallRequestPath())
			_ = syncDir(a.cfg.DataDir)
		}
	}
	log.Printf("[Node] panel %s: reinstall %s failed: %s", conn.label(), next.ID, message)
	return &next
}

var instanceNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,19}$`)

// instanceOperationLockHeld probes the shared per-instance
// operation flock without taking it: opening read-only and
// trying a non-blocking exclusive lock (flock works on a
// read-only fd; the service user cannot write the root-owned
// lock file). The installer writes cfg.Name = instance name, so
// the lock path is derivable; anything unexpected reads as
// "not held" and the old expiry behaviour applies.
func (a *Agent) instanceOperationLockHeld() bool {
	name := a.cfg.Name
	if !instanceNamePattern.MatchString(name) {
		return false
	}
	dir := os.Getenv("RMD_NODE_LOCK_DIR")
	if dir == "" {
		dir = "/run/lock"
	}
	f, err := openInstanceLockProbe(filepath.Join(dir, "rmd-node-"+name+".lock"))
	if err != nil {
		return false
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return false
	}
	if err := tryLockFile(f); err != nil {
		return true // someone holds it
	}
	unlockFile(f)
	return false
}

// handleReinstallDirective accepts (or dedupes/refuses) one panel
// directive for this connection. Called only on an approved
// heartbeat; other connections are untouched except that the
// instance-wide request file serialises the actual reinstall.
func (a *Agent) handleReinstallDirective(ctx context.Context, conn *panelConnection, cred *Credential, d *ReinstallDirective) {
	if d == nil || !reinstallIDPattern.MatchString(d.ID) {
		if d != nil {
			log.Printf("[Node] panel %s: ignoring reinstall directive with invalid id", conn.label())
		}
		return
	}
	a.reinstallMu.Lock()
	defer a.reinstallMu.Unlock()
	now := time.Now().Unix()
	statePath := conn.cfg.reinstallStatePath()
	st, err := loadReinstallState(statePath)
	if err != nil {
		// Corrupt dedupe state may hide an already-executed id:
		// refuse honestly instead of risking a second reinstall.
		log.Printf("[Node] panel %s: %v; refusing reinstall directive", conn.label(), err)
		a.setReinstallTransient(conn, &ReinstallStatus{
			ID: d.ID, State: "failed", UpdatedAt: now,
			Message: "نصب مجدد شروع نشد: وضعیت ذخیره‌شدهٔ نصب مجدد روی نود خراب است؛ وضعیت نود را با پشتیبانی بررسی کنید.",
		})
		return
	}
	if st != nil && st.ID == d.ID {
		// Dedupe: this exact request was already accepted (or
		// finished). Its stored state is what heartbeats report;
		// it is never executed again.
		return
	}
	if st != nil && st.State == "running" {
		// Another request from this panel is still in flight.
		// Report this one failed honestly instead of queueing it
		// over the running reinstall or losing the first report.
		// First give the running one its chance to adopt a result
		// or expire, so a finished reinstall does not block.
		if adopted := a.adoptReinstallResult(conn, st); adopted != nil {
			st = adopted
		} else if failed := a.expireStuckReinstall(conn, st); failed != nil {
			st = failed
		}
		if st.State == "running" {
			a.setReinstallTransient(conn, &ReinstallStatus{
				ID: d.ID, State: "failed", UpdatedAt: now,
				Message: "نصب مجدد دیگری روی این نود در حال انجام است؛ این درخواست شروع نشد. تا پایان آن صبر کنید و دوباره درخواست بدهید.",
			})
			return
		}
	}
	// Instance-wide serialisation: a request file (or a claimed
	// one) from another connection means a reinstall of this
	// shared instance is already queued/running.
	for _, path := range []string{a.cfg.reinstallRequestPath(), a.cfg.reinstallProcessingPath()} {
		if raw, err := readStateFileBounded(path, 64<<10); err == nil {
			var other reinstallRequest
			if json.Unmarshal(raw, &other) == nil && other.ID != "" && other.ID != d.ID {
				a.persistReinstallFailure(conn, d, now,
					"نصب مجدد دیگری روی این سرور در حال انجام است؛ این درخواست شروع نشد. تا پایان آن صبر کنید و دوباره درخواست بدهید.")
				return
			}
		}
	}
	// Shared-gateway cooldown (round 17): a reinstall restarts
	// the whole instance for every customer on it, so a
	// DIFFERENT connection's request within the cooldown of the
	// last executed reinstall is refused honestly instead of
	// bouncing the gateway again. Same connection (retrying its
	// own) and dedicated nodes are not cooled down.
	if len(a.cfg.Panels) > 1 {
		if raw, err := readStateFileBounded(a.cfg.reinstallCooldownPath(), 64<<10); err == nil {
			var cd reinstallCooldown
			if json.Unmarshal(raw, &cd) == nil && cd.FinishedAt > 0 &&
				cd.Connection != conn.name &&
				now-cd.FinishedAt < int64(reinstallSharedCooldown.Seconds()) {
				remainMin := (int64(reinstallSharedCooldown.Seconds()) - (now - cd.FinishedAt) + 59) / 60
				a.persistReinstallFailure(conn, d, now, fmt.Sprintf(
					"نصب مجدد دیگری روی این سرور مشترک تازه انجام شده است؛ برای جلوگیری از قطعی پیاپی همهٔ مشتری‌ها، این درخواست شروع نشد. حدود %d دقیقهٔ دیگر دوباره درخواست بدهید.", remainMin))
				return
			}
		}
	}
	if d.ExpiresAt > 0 && now > d.ExpiresAt {
		a.persistReinstallFailure(conn, d, now,
			"مهلت این درخواست نصب مجدد گذشته بود و شروع نشد؛ دوباره از پنل درخواست بدهید.")
		return
	}
	// Accept: persist running FIRST (dedupe survives the service
	// stop the reinstall itself causes), report running to the
	// panel, then hand the request to the root helper.
	next := &reinstallState{
		ID: d.ID, NewToken: d.NewToken, State: "running",
		Message:     "نصب مجدد روی سرور نود در حال انجام است.",
		RequestedAt: d.RequestedAt, ExpiresAt: d.ExpiresAt,
		StartedAt: now, UpdatedAt: now,
	}
	if err := saveReinstallState(statePath, next); err != nil {
		log.Printf("[Node] panel %s: saving reinstall state failed: %v", conn.label(), err)
		a.setReinstallTransient(conn, &ReinstallStatus{
			ID: d.ID, State: "failed", UpdatedAt: now,
			Message: "نصب مجدد شروع نشد: وضعیت آن روی نود ذخیره نشد؛ فضای دیسک و وضعیت نود را بررسی کنید.",
		})
		return
	}
	log.Printf("[Node] panel %s: reinstall %s accepted (new_token=%v)", conn.label(), d.ID, d.NewToken)
	a.reportReinstallRunning(ctx, conn, cred)
	reqRaw, err := json.Marshal(reinstallRequest{
		ID: d.ID, NewToken: d.NewToken, Connection: conn.name,
		RequestedAt: d.RequestedAt, ExpiresAt: d.ExpiresAt,
	})
	if err == nil {
		// 0644 like the staged-update metadata: no secret inside,
		// the root helper reads it and refuses symlinks itself.
		err = writeFileAtomic(a.cfg.reinstallRequestPath(), reqRaw, 0o644)
	}
	if err != nil {
		log.Printf("[Node] panel %s: writing reinstall request for helper failed: %v", conn.label(), err)
		next.State = "failed"
		next.Message = "نصب مجدد شروع نشد: درخواست آن برای helper سرور نود نوشته نشد؛ فضای دیسک و وضعیت نود را بررسی کنید."
		next.UpdatedAt = time.Now().Unix()
		_ = saveReinstallState(statePath, next)
	}
}

// persistReinstallFailure records a terminal failed state for a
// directive that never started, so its id is deduped too.
func (a *Agent) persistReinstallFailure(conn *panelConnection, d *ReinstallDirective, now int64, message string) {
	st := &reinstallState{
		ID: d.ID, NewToken: d.NewToken, State: "failed",
		Message: message, RequestedAt: d.RequestedAt,
		ExpiresAt: d.ExpiresAt, StartedAt: now, UpdatedAt: now,
	}
	if err := saveReinstallState(conn.cfg.reinstallStatePath(), st); err != nil {
		log.Printf("[Node] panel %s: saving reinstall failure failed: %v", conn.label(), err)
		a.setReinstallTransient(conn, &ReinstallStatus{
			ID: d.ID, State: "failed", Message: message, UpdatedAt: now,
		})
	}
}

func (a *Agent) setReinstallTransient(conn *panelConnection, status *ReinstallStatus) {
	a.mu.Lock()
	conn.reinstallTransient = status
	a.mu.Unlock()
}

// reportReinstallRunning sends one immediate heartbeat carrying
// the running status, before the helper stops this service for
// the reinstall. Best effort: the stored state is reported by
// every later heartbeat either way, and the directive in the
// answer is deliberately not processed again (dedupe by id).
func (a *Agent) reportReinstallRunning(ctx context.Context, conn *panelConnection, cred *Credential) {
	if cred == nil || conn.client == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, nextCursor, advanceCursor :=
		a.buildHeartbeatRequestPending(conn, cred)
	if _, err := conn.client.Heartbeat(rctx, cred, req); err != nil {
		log.Printf("[Node] panel %s: reporting reinstall running failed (will report on next heartbeat): %v", conn.label(), err)
	} else {
		// Round 71: consume the usage window only on success.
		a.commitUsageCursor(conn, nextCursor, advanceCursor)
	}
}
