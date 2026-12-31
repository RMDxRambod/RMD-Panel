package update

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Rollback support.
//
// Before an update starts, the running binary is copied beside the
// install (whiteprivatedns.prev) and a small state file records the
// previous/target versions. The new process marks the update healthy
// once it is up; if the target never becomes healthy inside the window,
// DecideRollback says to restore the previous binary. scripts/update.sh
// keeps its own backup/rollback for a binary that cannot start at all;
// this layer covers manual rollback from the panel and a started-but-
// unhealthy update. Panel data is never touched by a rollback.

const (
	previousBinaryName = "rmd-panel.prev"
	updateStateName    = ".update-state.json"
	// operationStateName is the cross-process operation guard:
	// created O_EXCL before snapshot/apply/rollback and removed
	// only when the operation really ends (helper/installer
	// completion or MarkHealthy), so a second operation is
	// refused for the whole helper window, across the
	// daemon restart the update itself causes.
	operationStateName = ".update-operation.json"
	// HealthWindow is how long a started update may stay unconfirmed
	// before automatic rollback is decided.
	HealthWindow = 10 * time.Minute
)

// UpdateState is persisted beside the binary across the restart.
type UpdateState struct {
	PreviousVersion string `json:"previous_version,omitempty"`
	TargetVersion   string `json:"target_version,omitempty"`
	StartedAt       int64  `json:"started_at,omitempty"`
	// Phase: "downloading" from snapshot until the installer
	// swaps the binary (its state write omits phase = swapped).
	// Round 47: the health window must start at swap, not at
	// snapshot -- a daemon restart during a >10min download
	// otherwise rolled back a healthy in-flight update.
	Phase      string `json:"phase,omitempty"`
	Healthy    bool   `json:"healthy,omitempty"`
	RolledBack bool   `json:"rolled_back,omitempty"`
	// FailedVersion is the release that was rolled back. The
	// automatic updater must never re-apply it: without this, the
	// old binary booted, saw the same "newer" release, installed
	// it, failed health, rolled back — forever. A manual apply by
	// the admin still works (SnapshotPrevious starts a fresh
	// state), and a newer release is unaffected.
	FailedVersion string `json:"failed_version,omitempty"`
	// RollbackStartedAt: rollback unit launched; RolledBack is
	// only recorded once the previous version boots healthy.
	RollbackStartedAt int64 `json:"rollback_started_at,omitempty"`
	// PreviousSHA256 pins the snapshot binary: rollback verifies
	// the .prev file is exactly the binary that was snapshotted
	// (not truncated, swapped, or built for another arch).
	PreviousSHA256 string `json:"previous_sha256,omitempty"`
	// BackupDir is the installer's pre-update backup directory
	// (config/env/default-node.desired) for this update, synced
	// by the installer when it refreshes .prev; the root helper
	// rollback restores config/env from it, not just the binary.
	BackupDir string `json:"backup_dir,omitempty"`
}

// Operation phases recorded in the guard (round 48). The
// daemon-owned phases heartbeat by progress touches from this
// process; the shell-owned phases are touched by the root
// helper / installer. A manual click must be able to see WHAT
// is running, not just that something is.
const (
	PhasePreparing         = "preparing"
	PhaseSnapshot          = "snapshot"
	PhaseDownloading       = "downloading"
	PhaseVerifying         = "verifying"
	PhaseWaitingHelper     = "waiting-helper"
	PhaseHelperDownloading = "helper-downloading"
	PhaseInstalling        = "installing"
	PhaseHealthCheck       = "health-check"
	PhaseRollingBack       = "rolling-back"
)

// heartbeatStaleWindow bounds a daemon-owned phase with no
// progress touch: every daemon phase is internally bounded
// well below it (snapshot copy touches as it writes, downloads
// carry 30s client timeouts, systemctl queries 5s), so a
// heartbeat older than this means the owner wedged or died
// before handoff and the guard recovers in minutes instead of
// wedging updates for the whole operationWindow. Shell-owned
// phases never stale-clear on heartbeat: a legacy helper (the
// first hop) writes no heartbeat at all and its download may
// legitimately run far longer; operationWindow still bounds
// them, and the heartbeat there is visibility, not a lease.
const heartbeatStaleWindow = 5 * time.Minute

func daemonOwnedPhase(phase string) bool {
	switch phase {
	case PhasePreparing, PhaseSnapshot, PhaseDownloading,
		PhaseVerifying:
		return true
	}
	return false
}

// operationState is the persisted cross-process guard record.
// Round 48: ID makes compare-delete survive heartbeat rewrites
// (the old exact-bytes compare meant any heartbeat update
// would have stranded the guard), Phase/UpdatedAt/Heartbeat
// make the running operation visible and a wedged pre-handoff
// owner recoverable. Legacy records without these fields keep
// the old operationWindow behaviour.
type operationState struct {
	ID        string `json:"id,omitempty"`
	Action    string `json:"action"`
	Tag       string `json:"tag,omitempty"`
	Phase     string `json:"phase,omitempty"`
	StartedAt int64  `json:"started_at"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
	Heartbeat bool   `json:"heartbeat,omitempty"`
	PID       int    `json:"pid,omitempty"`
}

// OperationStatus is the public view of the running operation,
// served to the panel so a manual click sees the current
// action/phase instead of a bare "in progress".
type OperationStatus struct {
	Action    string `json:"action"`
	Tag       string `json:"tag,omitempty"`
	Phase     string `json:"phase,omitempty"`
	StartedAt int64  `json:"started_at"`
	UpdatedAt int64  `json:"updated_at,omitempty"`
	Heartbeat bool   `json:"heartbeat,omitempty"`
}

func (op operationState) status() OperationStatus {
	return OperationStatus{
		Action: op.Action, Tag: op.Tag, Phase: op.Phase,
		StartedAt: op.StartedAt, UpdatedAt: op.UpdatedAt,
		Heartbeat: op.Heartbeat,
	}
}

// inProgressError wraps ErrInProgress with what is actually
// running (action, tag, phase, age, last heartbeat).
func inProgressError(op operationState, now time.Time) error {
	phase := op.Phase
	if phase == "" {
		phase = "unknown"
	}
	what := op.Action
	if op.Tag != "" {
		what += " " + op.Tag
	}
	msg := fmt.Sprintf("%s is in phase %q", what, phase)
	if op.StartedAt > 0 {
		msg += fmt.Sprintf(", started %s ago",
			now.Sub(time.Unix(op.StartedAt, 0)).Round(time.Second))
	}
	if op.UpdatedAt > 0 {
		msg += fmt.Sprintf(", last heartbeat %s ago",
			now.Sub(time.Unix(op.UpdatedAt, 0)).Round(time.Second))
	}
	return fmt.Errorf("%w: %s", ErrInProgress, msg)
}

func (c *Checker) operationPath() string {
	return filepath.Join(c.installDir(), operationStateName)
}

// operationLockName is the never-deleted flock file serialising
// guard check/create/compare-delete across processes (round 10).
const operationLockName = ".update-operation.lock"

// withOperationLock runs fn under the cross-process guard lock.
// Round 9's rename-aside compare-and-delete opened a window in
// which the guard path was ABSENT: a second process could
// acquire a fresh guard there, and the clearer then either
// deleted the fresh guard or linked its stale record back over
// the live operation. Holding one flock across
// read-compare-remove (clear) and check-create (acquire) makes
// both atomic with no absent-guard window at all.
func (c *Checker) withOperationLock(fn func() error) error {
	f, err := lockOperationFile(
		filepath.Join(c.installDir(), operationLockName))
	if err != nil {
		return err
	}
	defer unlockOperationFile(f)
	return fn()
}

// operationActive reports the recorded operation when it still
// blocks a new one. A record older than operationWindow is dead
// (helper timeout is 3600s + stop tail) and a request that sat unclaimed
// past claimWindow with the helper service not running is lost
// (watcher dead): both recover by clearing the guard (and the
// stale request) instead of wedging updates forever.
func (c *Checker) operationActive(now time.Time) (operationState, bool) {
	op, _, active := c.operationActiveRaw(now)
	return op, active
}

// operationActiveRaw also returns the exact guard bytes it read,
// so a caller clearing an expired/stale guard can prove it is
// removing THAT record and not a fresh operation another
// process acquired in between (round 9 race: both processes saw
// the expired guard, A cleared it and took a new one, B's
// unconditional remove then deleted A's live guard).
func (c *Checker) operationActiveRaw(now time.Time) (operationState, []byte, bool) {
	var op operationState
	var raw []byte
	var active bool
	_ = c.withOperationLock(func() error {
		op, raw, active = c.operationActiveRawLocked(now)
		return nil
	})
	return op, raw, active
}

// orphanUpdateRequestName is where a quarantined orphan
// request lands (round 46): kept for diagnosis, never
// watched by the helper .path unit, one copy only.
const orphanUpdateRequestName = updateRequestName + ".orphan"

// quarantineStaleUpdateRequestLocked moves a stale request
// file aside (caller holds the operation lock). Only a
// request older than claimWindow with the helper service
// not running qualifies: a fresh request may be about to
// be claimed, and a running helper may claim a queued one
// late legitimately. Returns true when the request path
// is now clear.
func (c *Checker) quarantineStaleUpdateRequestLocked(now time.Time) bool {
	reqPath := filepath.Join(c.installDir(), updateRequestName)
	info, err := os.Stat(reqPath)
	if err != nil {
		return os.IsNotExist(err)
	}
	if now.Sub(info.ModTime()) < claimWindow ||
		c.helperServiceRunning() {
		return false
	}
	quarantine := filepath.Join(c.installDir(),
		orphanUpdateRequestName)
	_ = os.Remove(quarantine)
	if err := os.Rename(reqPath, quarantine); err != nil {
		// Quarantine is best-effort evidence; clearing the
		// wedged request is the point.
		if rerr := os.Remove(reqPath); rerr != nil {
			return false
		}
	}
	_ = syncDir(c.installDir())
	return true
}

// operationActiveRawLocked is operationActiveRaw under the guard
// lock: expiring/clearing a stale record and a concurrent
// acquire cannot interleave.
func (c *Checker) operationActiveRawLocked(now time.Time) (operationState, []byte, bool) {
	var op operationState
	raw, err := readStateFileBounded(c.operationPath(), 64<<10)
	if err != nil {
		if os.IsNotExist(err) {
			// Round 46: an ORPHAN request -- no operation
			// record at all, older than claimWindow --
			// wedged every later Apply at 409 forever
			// (acquire succeeded, writeUpdateRequest
			// refused the leftover, release, repeat).
			// The operation that wrote it is gone (guard
			// cleared/expired, daemon restarted, helper
			// never claimed it), so quarantine it under
			// the operation lock and let Apply proceed.
			// A fresh orphan is left alone: the helper
			// may still claim it.
			c.quarantineStaleUpdateRequestLocked(now)
		}
		return op, nil, false
	}
	// Round 16: a guard stamped far in the future (clock jump,
	// planted/corrupt record) blocked updates until that future
	// time PLUS the whole window -- potentially years. Skew
	// beyond 5 minutes is corruption, not a live operation: it
	// ages by mtime like any corrupt guard, and a future mtime
	// beyond the same skew clears immediately instead of
	// wedging every later update.
	const guardClockSkew = 5 * time.Minute
	corrupt := json.Unmarshal(raw, &op) != nil || op.StartedAt <= 0 ||
		op.StartedAt > now.Add(guardClockSkew).Unix() ||
		(op.Action != "update" && op.Action != "rollback" &&
			op.Action != "installer" &&
			op.Action != "snapshot")
	if corrupt {
		// Corrupt guard: age it by mtime, capped at claimWindow
		// -- a torn write either completes within moments or its
		// writer is dead; it must not block for the full 35m
		// operation window, and never past a future mtime.
		if info, serr := os.Stat(c.operationPath()); serr == nil {
			mtime := info.ModTime()
			if mtime.After(now.Add(guardClockSkew)) {
				// fall through to clear below
			} else if now.Sub(mtime) < claimWindow {
				return op, raw, true
			}
		}
		c.clearOperationMatchingLocked(func(got []byte) bool {
			return bytes.Equal(got, raw)
		})
		return op, nil, false
	}
	age := now.Unix() - op.StartedAt
	if age < 0 {
		age = 0 // small clock skew: treat as just started
	}
	if time.Duration(age)*time.Second >= operationWindow {
		if c.clearOperationMatchingLocked(func(got []byte) bool {
			return bytes.Equal(got, raw)
		}) {
			_ = os.Remove(filepath.Join(c.installDir(), updateRequestName))
		}
		return op, nil, false
	}
	// Round 48: a daemon-owned phase whose progress heartbeat
	// went stale is a wedged/dead pre-handoff owner (every such
	// phase touches far more often than the window). Recover
	// now instead of blocking retries for operationWindow.
	// Shell-owned phases and legacy records (no heartbeat)
	// never take this path.
	if op.Heartbeat && daemonOwnedPhase(op.Phase) &&
		op.UpdatedAt > 0 &&
		now.Unix()-op.UpdatedAt >
			int64(heartbeatStaleWindow/time.Second) {
		if c.clearOperationMatchingLocked(func(got []byte) bool {
			return bytes.Equal(got, raw)
		}) {
			_ = os.Remove(filepath.Join(c.installDir(), updateRequestName))
			_ = syncDir(c.installDir())
		}
		return op, nil, false
	}
	// Round 49: a shell-owned phase whose heartbeat is stale
	// AND whose helper is not running AND with no request
	// left to claim is a dead helper, not a long install:
	// recover in minutes instead of operationWindow (80m).
	// A running helper or a queued request keeps the guard.
	if op.Heartbeat && !daemonOwnedPhase(op.Phase) &&
		op.UpdatedAt > 0 &&
		now.Unix()-op.UpdatedAt >
			int64(2*heartbeatStaleWindow/time.Second) &&
		!c.helperServiceRunning() {
		if _, serr := os.Stat(filepath.Join(
			c.installDir(), updateRequestName)); os.IsNotExist(serr) {
			if c.clearOperationMatchingLocked(func(got []byte) bool {
				return bytes.Equal(got, raw)
			}) {
				_ = syncDir(c.installDir())
			}
			return op, nil, false
		}
	}
	// Unclaimed-request recovery: the helper claims by moving
	// the request file away, so a request still present past
	// claimWindow while the helper service is not running was
	// never picked up (path watcher disabled/dead).
	if op.Action == "update" || op.Action == "rollback" {
		reqPath := filepath.Join(c.installDir(), updateRequestName)
		if info, serr := os.Stat(reqPath); serr == nil &&
			now.Sub(info.ModTime()) >= claimWindow &&
			!c.helperServiceRunning() {
			if c.clearOperationMatchingLocked(func(got []byte) bool {
				return bytes.Equal(got, raw)
			}) {
				_ = os.Remove(reqPath)
			}
			_ = syncDir(c.installDir())
			return op, nil, false
		}
	}
	return op, raw, true
}

// operationHandle is one acquired guard: progress touches
// (phase + heartbeat) and release are scoped to this
// operation's ID, so heartbeat rewrites by the helper/
// installer never strand the guard and an expired owner's
// release never lifts a successor's guard (round 48).
type operationHandle struct {
	c      *Checker
	id     string
	record []byte

	mu        sync.Mutex
	phase     string
	lastTouch time.Time
	handedOff bool
	released  bool
}

// Touch records progress: phase + heartbeat, throttled to one
// write per 10s per phase. Progress -- not a background
// goroutine -- is the heartbeat, so a wedged owner stops
// touching and its daemon-owned phase goes stale. A touch
// never recreates a cleared guard and never rewrites a
// successor's record (ID compare under the guard flock).
func (h *operationHandle) Touch(phase string) {
	h.mu.Lock()
	if h.handedOff || h.released {
		h.mu.Unlock()
		return
	}
	now := time.Now()
	if phase == h.phase && now.Sub(h.lastTouch) < 10*time.Second {
		h.mu.Unlock()
		return
	}
	h.phase = phase
	h.lastTouch = now
	h.mu.Unlock()
	h.c.touchOperation(h.id, phase, true)
}

// Handoff marks the operation as owned by the helper/
// installer from here: phase is recorded with heartbeat OFF
// (the shell side turns it back on when it touches; a legacy
// helper that never touches must not look stale), and this
// process stops touching so it cannot mask a dead helper.
func (h *operationHandle) Handoff(phase string) {
	h.mu.Lock()
	if h.handedOff || h.released {
		h.mu.Unlock()
		return
	}
	h.handedOff = true
	h.phase = phase
	h.lastTouch = time.Now()
	h.mu.Unlock()
	h.c.touchOperation(h.id, phase, false)
}

// Release removes only THIS operation's guard (by ID).
func (h *operationHandle) Release() {
	h.mu.Lock()
	if h.released {
		h.mu.Unlock()
		return
	}
	h.released = true
	h.mu.Unlock()
	h.c.clearOperationIf(h.record)
}

// touchOperation rewrites the guard's phase/heartbeat iff it
// still carries id, atomically (tmp+rename) under the guard
// flock. Best-effort: a failed touch never fails the update.
func (c *Checker) touchOperation(id, phase string, heartbeat bool) {
	_ = c.withOperationLock(func() error {
		raw, err := readStateFileBounded(c.operationPath(), 64<<10)
		if err != nil {
			return nil
		}
		var op operationState
		if json.Unmarshal(raw, &op) != nil || op.ID != id {
			return nil
		}
		op.Phase = phase
		op.UpdatedAt = time.Now().Unix()
		op.Heartbeat = heartbeat
		op.PID = os.Getpid()
		out, err := json.Marshal(op)
		if err != nil {
			return nil
		}
		tmp := c.operationPath() + ".tmp"
		f, err := os.OpenFile(tmp,
			os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return nil
		}
		if _, err := f.Write(append(out, '\n')); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return nil
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return nil
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return nil
		}
		if err := os.Rename(tmp, c.operationPath()); err != nil {
			_ = os.Remove(tmp)
			return nil
		}
		_ = syncDir(c.installDir())
		return nil
	})
}

func newOperationID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%d-%d", time.Now().UnixNano(), os.Getpid())
	}
	return hex.EncodeToString(b[:])
}

// acquireOperation takes the cross-process guard or returns a
// detailed ErrInProgress. Callers that hand the operation to
// the helper/installer keep it until that side finishes (it
// clears the file) or MarkHealthy runs. Check-and-create runs
// under the guard flock (round 10), so a concurrent clear
// cannot slip a fresh guard into a rename window and two
// operations can never both believe they hold it.
func (c *Checker) acquireOperation(action, tag string) (func(), error) {
	phase := PhasePreparing
	if action == "snapshot" {
		phase = PhaseSnapshot
	}
	h, err := c.acquireOperationHandle(action, tag, phase)
	if err != nil {
		return nil, err
	}
	return h.Release, nil
}

func (c *Checker) acquireOperationHandle(action, tag, phase string) (*operationHandle, error) {
	now := time.Now()
	id := newOperationID()
	raw, err := json.Marshal(operationState{
		ID: id, Action: action, Tag: tag, Phase: phase,
		StartedAt: now.Unix(), UpdatedAt: now.Unix(),
		Heartbeat: daemonOwnedPhase(phase), PID: os.Getpid(),
	})
	if err != nil {
		return nil, err
	}
	record := append(raw, '\n')
	var acquireErr error
	lockErr := c.withOperationLock(func() error {
		if op, _, active := c.operationActiveRawLocked(time.Now()); active {
			acquireErr = inProgressError(op, time.Now())
			return nil
		}
		f, err := os.OpenFile(c.operationPath(),
			os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			if os.IsExist(err) {
				// Lost a race outside the flock discipline
				// (legacy writer): report what is there.
				var op operationState
				if got, rerr := readStateFileBounded(
					c.operationPath(), 64<<10); rerr == nil {
					_ = json.Unmarshal(got, &op)
				}
				if op.Action == "" {
					op.Action = "update"
				}
				acquireErr = inProgressError(op, time.Now())
			} else {
				acquireErr = fmt.Errorf(
					"update: could not record operation state: %w", err)
			}
			return nil
		}
		if _, err := f.Write(record); err != nil {
			_ = f.Close()
			c.clearOperationMatchingLocked(func(got []byte) bool {
				return bytes.HasPrefix(record, got)
			})
			acquireErr = err
			return nil
		}
		if err := f.Sync(); err != nil {
			_ = f.Close()
			c.clearOperationMatchingLocked(func(got []byte) bool {
				return bytes.HasPrefix(record, got)
			})
			acquireErr = err
			return nil
		}
		if err := f.Close(); err != nil {
			c.clearOperationMatchingLocked(func(got []byte) bool {
				return bytes.HasPrefix(record, got)
			})
			acquireErr = err
			return nil
		}
		if err := syncDir(c.installDir()); err != nil {
			c.clearOperationMatchingLocked(func(got []byte) bool {
				return bytes.HasPrefix(record, got)
			})
			acquireErr = err
			return nil
		}
		return nil
	})
	if lockErr != nil {
		return nil, fmt.Errorf(
			"update: could not lock operation guard: %w", lockErr)
	}
	if acquireErr != nil {
		return nil, acquireErr
	}
	return &operationHandle{
		c: c, id: id, record: record,
		phase: phase, lastTouch: now,
	}, nil
}

// clearOperation removes the guard record currently on disk
// (operation finished), under the guard lock.
func (c *Checker) clearOperation() {
	_ = c.withOperationLock(func() error {
		c.clearOperationMatchingLocked(func([]byte) bool { return true })
		return nil
	})
}

// clearOperationIf compare-and-deletes the guard under the
// guard flock: read, compare and remove are one atomic step
// against every acquirer/clearer, with no rename-aside window
// in which the guard is absent (round 10).
func (c *Checker) clearOperationIf(expected []byte) bool {
	// Round 48: heartbeat rewrites change the guard bytes, so
	// identity is the operation ID when the expected record
	// carries one; legacy records keep exact-bytes compare.
	var want operationState
	wantID := ""
	if json.Unmarshal(expected, &want) == nil {
		wantID = want.ID
	}
	cleared := false
	_ = c.withOperationLock(func() error {
		cleared = c.clearOperationMatchingLocked(
			func(got []byte) bool {
				if wantID != "" {
					var cur operationState
					return json.Unmarshal(got, &cur) == nil &&
						cur.ID == wantID
				}
				return bytes.Equal(got, expected)
			})
		return nil
	})
	return cleared
}

// clearOperationMatchingLocked deletes the guard iff its exact
// current bytes match. Caller holds the guard lock.
func (c *Checker) clearOperationMatchingLocked(match func([]byte) bool) bool {
	got, err := readStateFileBounded(c.operationPath(), 64<<10)
	if err != nil || !match(got) {
		return false
	}
	if err := os.Remove(c.operationPath()); err != nil {
		return false
	}
	_ = syncDir(c.installDir())
	return true
}

// AutoUpdateBlocked reports whether the AUTOMATIC updater must skip
// this candidate: it is the version that already failed and was
// rolled back, or it is the still-unhealthy pending target of an
// update whose rollback decision has not landed yet.
func (c *Checker) AutoUpdateBlocked(latest string) bool {
	if latest == "" {
		return false
	}
	st, err := c.loadStateStrict()
	if err != nil {
		// Corrupt state may be hiding the failed-version guard:
		// automatic updates stay off until it is repaired, rather
		// than looping install-fail-rollback.
		return true
	}
	if st.FailedVersion != "" && latest == st.FailedVersion {
		return true
	}
	if st.TargetVersion == latest && !st.Healthy && !st.RolledBack &&
		c.current != st.TargetVersion {
		return true
	}
	return false
}

func (c *Checker) installDir() string {
	if c.dir != "" {
		return c.dir
	}
	return installedDir
}

func (c *Checker) previousBinaryPath() string {
	return filepath.Join(c.installDir(), previousBinaryName)
}

func (c *Checker) statePath() string {
	return filepath.Join(c.installDir(), updateStateName)
}

// LoadState reads the persisted update state (zero value when absent
// or unreadable; display paths only — decisions use loadStateStrict).
func (c *Checker) LoadState() UpdateState {
	st, _ := c.loadStateStrict()
	return st
}

// loadStateStrict distinguishes absent (zero, no error) from
// corrupt: a corrupt state file must never be silently treated as
// "no update ever failed" nor overwritten by the next save.
func (c *Checker) loadStateStrict() (UpdateState, error) {
	var st UpdateState
	raw, err := readStateFileBounded(c.statePath(), 64<<10)
	if err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, fmt.Errorf("read update state: %w", err)
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return UpdateState{}, fmt.Errorf("update state %s is corrupt and was preserved: %w", c.statePath(), err)
	}
	if st.StartedAt < 0 || st.RollbackStartedAt < 0 {
		return UpdateState{}, fmt.Errorf("update state %s has negative timestamps", c.statePath())
	}
	if st.Healthy && st.RolledBack {
		return UpdateState{}, fmt.Errorf("update state %s is ambiguous (healthy and rolled back)", c.statePath())
	}
	return st, nil
}

// StateError reports a corrupt persisted update state, if any.
func (c *Checker) StateError() error {
	_, err := c.loadStateStrict()
	return err
}

func (c *Checker) saveState(st UpdateState) error {
	if _, err := c.loadStateStrict(); err != nil {
		return err // never overwrite a corrupt state file
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := c.statePath() + ".tmp"
	// Fsync the temp file BEFORE the rename (round 10): the
	// directory fsync after it only made the rename durable,
	// so a power cut could resurrect a zero-length/torn state
	// file -- exactly the corrupt state loadStateStrict then
	// refuses to overwrite, wedging rollback/auto-update.
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, c.statePath()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(c.installDir())
}

// SnapshotPrevious copies the running binary aside before an
// update. It takes the cross-process operation guard for its
// duration: a snapshot racing an apply/rollback would swap .prev
// and the checksum state under the running operation.
func (c *Checker) SnapshotPrevious(target string) error {
	op, err := c.acquireOperationHandle("snapshot", target, PhaseSnapshot)
	if err != nil {
		return err
	}
	defer op.Release()
	return c.snapshotPrevious(target,
		func() { op.Touch(PhaseSnapshot) })
}

// touchWriter reports copy progress as operation heartbeat
// touches (throttled inside Touch).
type touchWriter struct {
	w     io.Writer
	touch func()
}

func (t touchWriter) Write(p []byte) (int, error) {
	n, err := t.w.Write(p)
	if t.touch != nil {
		t.touch()
	}
	return n, err
}

func (c *Checker) snapshotPrevious(target string, touch func()) error {
	src := filepath.Join(c.installDir(), binaryName)
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := c.previousBinaryPath() + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	hash := sha256.New()
	if _, err := io.Copy(touchWriter{
		w: io.MultiWriter(out, hash), touch: touch,
	}, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, c.previousBinaryPath()); err != nil {
		return err
	}
	if err := syncDir(c.installDir()); err != nil {
		return err
	}
	return c.saveState(UpdateState{
		PreviousVersion: c.current, TargetVersion: target,
		StartedAt: time.Now().Unix(), Phase: "downloading",
		PreviousSHA256: hex.EncodeToString(hash.Sum(nil)),
	})
}

// snapshotPreviousTx is snapshotPrevious with rollback of the
// snapshot itself (round 29): the prior .prev binary is
// renamed aside and the prior state remembered, so an Apply
// that fails before the operation really starts restores
// exactly what was there — no phantom target version, no
// .prev silently replaced by a snapshot of an update that
// never ran. commit drops the renamed-aside copy once the
// operation has really started.
func (c *Checker) snapshotPreviousTx(target string, touch func()) (cleanup func() error, commit func(), err error) {
	priorState, err := c.loadStateStrict()
	if err != nil {
		return nil, nil, err
	}
	_, statErr := os.Stat(c.statePath())
	priorStateExists := statErr == nil
	backupPath := c.previousBinaryPath() + ".pre-snapshot"
	hadPrev := false
	if _, err := os.Stat(c.previousBinaryPath()); err == nil {
		hadPrev = true
		_ = os.Remove(backupPath)
		if err := os.Rename(c.previousBinaryPath(), backupPath); err != nil {
			return nil, nil, fmt.Errorf("set aside previous snapshot: %w", err)
		}
	}
	restore := func() error {
		var first error
		note := func(err error) {
			if err != nil && first == nil {
				first = err
			}
		}
		if err := os.Remove(c.previousBinaryPath()); err != nil && !os.IsNotExist(err) {
			note(err)
		}
		if hadPrev {
			note(os.Rename(backupPath, c.previousBinaryPath()))
		}
		if priorStateExists {
			note(c.saveState(priorState))
		} else if err := os.Remove(c.statePath()); err != nil && !os.IsNotExist(err) {
			note(err)
		}
		note(syncDir(c.installDir()))
		return first
	}
	if err := c.snapshotPrevious(target, touch); err != nil {
		if rerr := restore(); rerr != nil {
			return nil, nil, fmt.Errorf("%w (also restoring prior snapshot: %v)", err, rerr)
		}
		return nil, nil, err
	}
	commit = func() {
		if hadPrev {
			_ = os.Remove(backupPath)
			_ = syncDir(c.installDir())
		}
	}
	return restore, commit, nil
}

// RollbackAvailable reports whether a usable previous binary is on
// disk: present, an ELF for this architecture, and — when the
// snapshot recorded it — byte-identical to the snapshotted binary.
func (c *Checker) RollbackAvailable() bool {
	return c.verifyPreviousBinary() == nil
}

func (c *Checker) verifyPreviousBinary() error {
	return c.verifyPreviousBinaryTouch(nil)
}

func (c *Checker) verifyPreviousBinaryTouch(touch func()) error {
	info, err := os.Stat(c.previousBinaryPath())
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		return fmt.Errorf("previous binary is empty")
	}
	if err := checkELFArchFile(c.previousBinaryPath()); err != nil {
		return err
	}
	st, err := c.loadStateStrict()
	if err != nil {
		return err
	}
	if st.PreviousSHA256 != "" {
		f, err := os.Open(c.previousBinaryPath())
		if err != nil {
			return err
		}
		defer f.Close()
		hash := sha256.New()
		if _, err := io.Copy(touchWriter{w: hash, touch: touch}, f); err != nil {
			return err
		}
		if hex.EncodeToString(hash.Sum(nil)) != st.PreviousSHA256 {
			return fmt.Errorf("previous binary does not match the snapshot checksum; refusing rollback to an unverified binary")
		}
	}
	return nil
}

// checkELFArchFile verifies an ELF header for this architecture.
func checkELFArchFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := make([]byte, 20)
	if _, err := io.ReadFull(f, hdr); err != nil {
		return fmt.Errorf("previous binary is not an executable")
	}
	if hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
		return fmt.Errorf("previous binary is not an ELF binary")
	}
	machine := uint16(hdr[18]) | uint16(hdr[19])<<8
	want := map[string]uint16{"amd64": 62, "arm64": 183}[runtime.GOARCH]
	if want == 0 || machine != want {
		return fmt.Errorf("previous binary architecture mismatch (ELF machine %d, want %s)", machine, runtime.GOARCH)
	}
	return nil
}

// MarkHealthy confirms the running (target) version came up well. It
// only marks when this process IS the target version: after a failed
// update the old binary restarts and used to mark the update healthy,
// so the automatic rollback could never fire.
func (c *Checker) MarkHealthy() {
	// Round 13: load-check-save-clear under the operation
	// flock. Unlocked, a concurrent update could write a
	// fresh state between load and save and MarkHealthy
	// then overwrote it with the stale record (and cleared
	// the new operation's guard).
	_ = c.withOperationLock(func() error {
		st, err := c.loadStateStrict()
		if err != nil {
			return nil // corrupt state preserved, never overwritten
		}
		if st.TargetVersion == "" || st.Healthy || st.RolledBack {
			// Round 67: a guard left by a manual install of
			// the same/newer version bannered for the whole
			// operation window. No pending state = no guard.
			c.clearSupersededGuardLocked()
			return nil
		}
		if versionAtLeast(c.current, st.TargetVersion) &&
			c.current != st.TargetVersion {
			// Running NEWER than the recorded target: the
			// operation was superseded (manual install).
			c.clearSupersededGuardLocked()
			return nil
		}
		if c.current == st.PreviousVersion && st.RollbackStartedAt > 0 {
			// The previous version is back and this process
			// (web + DNS stack) is up: rollback succeeded.
			st.RolledBack = true
			st.Healthy = false
			st.FailedVersion = st.TargetVersion
			_ = c.saveState(st)
			c.clearOperationMatchingLocked(
				func([]byte) bool { return true })
			return nil
		}
		if c.current != st.TargetVersion {
			return nil
		}
		st.Healthy = true
		st.FailedVersion = ""
		_ = c.saveState(st)
		// The target version is up healthy: the update
		// operation has really ended, so the guard lifts.
		c.clearOperationMatchingLocked(
			func([]byte) bool { return true })
		return nil
	})
}

// clearSupersededGuardLocked clears the operation guard
// only when its tag is already installed (or absent) -- a
// guard for a NEWER operation is never touched.
func (c *Checker) clearSupersededGuardLocked() {
	c.clearOperationMatchingLocked(func(raw []byte) bool {
		var op operationState
		if json.Unmarshal(raw, &op) != nil {
			return false
		}
		return op.Tag == "" ||
			versionAtLeast(c.current, op.Tag)
	})
}

func versionAtLeast(a, b string) bool {
	parse := func(v string) [3]int {
		var out [3]int
		v = strings.TrimPrefix(strings.TrimSpace(v), "v")
		if i := strings.IndexByte(v, '-'); i >= 0 {
			v = v[:i]
		}
		for i, part := range strings.SplitN(v, ".", 3) {
			n := 0
			for _, ch := range part {
				if ch < '0' || ch > '9' {
					break
				}
				n = n*10 + int(ch-'0')
			}
			out[i] = n
		}
		return out
	}
	av, bv := parse(a), parse(b)
	for i := range av {
		if av[i] != bv[i] {
			return av[i] > bv[i]
		}
	}
	return true
}

// CurrentVersion is the running build's tag.
func (c *Checker) CurrentVersion() string { return c.current }

// DecideRollback is the pure health decision: roll back when an update
// was started, never confirmed healthy, and the window has passed.
func DecideRollback(st UpdateState, now time.Time) bool {
	if st.TargetVersion == "" || st.Healthy || st.RolledBack || st.StartedAt == 0 {
		return false
	}
	if st.Phase == "downloading" {
		// Binary not swapped yet; the old version is still
		// the running one and there is nothing to roll back.
		return false
	}
	// A start time far in the future is corrupt state (or a broken
	// clock): it must not defer the rollback decision forever.
	if st.StartedAt > now.Unix()+int64(HealthWindow/time.Second) {
		return true
	}
	return now.Unix()-st.StartedAt > int64(HealthWindow/time.Second)
}

// Rollback restores the previous binary and restarts the service via a
// transient systemd unit, so the restore completes even though this
// process is stopped by it.
func (c *Checker) Rollback() error {
	// An update operation whose target never became healthy
	// inside the health window is exactly what rollback exists
	// for: it must supersede that stale guard, not queue behind
	// it for the full operation window.
	if op, raw, active := c.operationActiveRaw(time.Now()); active &&
		op.Action == "update" {
		if st, err := c.loadStateStrict(); err == nil &&
			(DecideRollback(st, time.Now()) ||
				(st.Phase == "downloading" && st.StartedAt > 0 &&
					time.Now().Unix()-st.StartedAt >
						int64(HealthWindow/time.Second))) {
			if c.clearOperationIf(raw) {
				_ = os.Remove(filepath.Join(c.installDir(), updateRequestName))
			}
		}
	}
	// Cross-process guard for the whole rollback (helper window
	// up to 3600s + stop tail), not the old 10-minute in-memory window.
	op, err := c.acquireOperationHandle("rollback", "", PhasePreparing)
	if err != nil {
		return err
	}
	started := false
	defer func() {
		if !started {
			op.Release()
		}
	}()
	if reason := c.canApply(); reason != "" {
		return fmt.Errorf("%s", reason)
	}
	op.Touch(PhaseVerifying)
	if err := c.verifyPreviousBinaryTouch(
		func() { op.Touch(PhaseVerifying) }); err != nil {
		return fmt.Errorf("update: no usable previous version is stored for rollback: %w", err)
	}
	st, err := c.loadStateStrict()
	if err != nil {
		return err
	}
	if c.helperAvailable() {
		// Non-root daemon: the root helper performs the swap +
		// restart + health check (it re-verifies the .prev
		// checksum from the state file before touching the
		// binary). Record intent only after the request lands.
		op.Touch(PhasePreparing)
		if err := c.writeUpdateRequest("rollback", ""); err != nil {
			return err
		}
		op.Handoff(PhaseWaitingHelper)
		// The request has landed: the helper may claim it at
		// any moment, so the rollback is live from here. A
		// saveState failure must NOT release the operation
		// guard (round 12) -- the deferred release used to
		// lift it while the helper rollback was running,
		// letting a second update interleave with it. The
		// helper/MarkHealthy/expiry lifts the guard when the
		// operation really ends.
		started = true
		st.RollbackStartedAt = time.Now().Unix()
		if err := c.saveState(st); err != nil {
			return fmt.Errorf("update: rollback requested but state could not be recorded: %w", err)
		}
		return nil
	}
	target := filepath.Join(c.installDir(), binaryName)
	// Atomic swap: stage beside the target, fsync, rename over
	// it — cp -f truncates the running binary in place and a
	// crash mid-copy leaves neither version runnable. Then
	// restart and verify the service actually stays up; the
	// state file records RolledBack only from inside the unit
	// AFTER that health check passes, never on mere launch.
	// Handoff before launch, same reasoning as Apply: a
	// daemon-owned phase must not stale-clear under the
	// running rollback unit.
	op.Handoff(PhaseRollingBack)
	script := fmt.Sprintf(
		"set -e; staged=$(mktemp %q); cp -f %q \"$staged\"; chmod 755 \"$staged\"; "+
			"sync \"$staged\" 2>/dev/null || true; "+
			"mv -f \"$staged\" %q; sync %q 2>/dev/null || true; "+
			"systemctl restart %s; sleep 5; "+
			"systemctl is-active --quiet %s; rm -f %q",
		filepath.Join(c.installDir(), ".rollback.XXXXXX"),
		c.previousBinaryPath(), target, c.installDir(),
		serviceName, serviceName, c.operationPath())
	if err := c.run("systemd-run", "--unit=rmd-panel-rollback",
		"--collect", "--quiet", "bash", "-c", script); err != nil {
		return fmt.Errorf("update: could not start rollback: %w", err)
	}
	// The unit is launched: the rollback is live, so a
	// saveState failure must not release the guard either
	// (round 12, same as the helper branch above).
	started = true
	// Record intent, not success: RolledBack/FailedVersion are
	// set when the previous version is observed running healthy
	// (MarkRolledBackHealthy at boot), so a rollback unit that
	// fails does not burn the failed-version guard.
	st.RollbackStartedAt = time.Now().Unix()
	if err := c.saveState(st); err != nil {
		return fmt.Errorf("update: rollback started but state could not be recorded: %w", err)
	}
	return nil
}
