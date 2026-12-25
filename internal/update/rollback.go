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
	// refused for the whole 1800s helper window, across the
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
	Healthy         bool   `json:"healthy,omitempty"`
	RolledBack      bool   `json:"rolled_back,omitempty"`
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

// operationState is the persisted cross-process guard record.
type operationState struct {
	Action    string `json:"action"`
	Tag       string `json:"tag,omitempty"`
	StartedAt int64  `json:"started_at"`
	PID       int    `json:"pid,omitempty"`
}

func (c *Checker) operationPath() string {
	return filepath.Join(c.installDir(), operationStateName)
}

// operationActive reports the recorded operation when it still
// blocks a new one. A record older than operationWindow is dead
// (helper timeout is 1800s) and a request that sat unclaimed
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
	raw, err := os.ReadFile(c.operationPath())
	if err != nil {
		return op, nil, false
	}
	if json.Unmarshal(raw, &op) != nil || op.StartedAt <= 0 {
		// Corrupt guard: age it by mtime; a fresh corrupt file
		// still blocks (something is mid-operation), an old one
		// recovers.
		if info, serr := os.Stat(c.operationPath()); serr == nil &&
			now.Sub(info.ModTime()) < operationWindow {
			return op, raw, true
		}
		c.clearOperationIf(raw)
		return op, nil, false
	}
	age := now.Unix() - op.StartedAt
	if age < 0 {
		age = 0 // clock skew: treat as just started
	}
	if time.Duration(age)*time.Second >= operationWindow {
		if c.clearOperationIf(raw) {
			_ = os.Remove(filepath.Join(c.installDir(), updateRequestName))
		}
		return op, nil, false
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
			if c.clearOperationIf(raw) {
				_ = os.Remove(reqPath)
			}
			_ = syncDir(c.installDir())
			return op, nil, false
		}
	}
	return op, raw, true
}

// acquireOperation takes the cross-process guard or returns
// ErrInProgress. The returned release removes the guard; callers
// that hand the operation to the helper/installer keep it until
// that side finishes (it clears the file) or MarkHealthy runs.
func (c *Checker) acquireOperation(action, tag string) (func(), error) {
	if _, active := c.operationActive(time.Now()); active {
		return nil, ErrInProgress
	}
	raw, err := json.Marshal(operationState{
		Action: action, Tag: tag,
		StartedAt: time.Now().Unix(), PID: os.Getpid(),
	})
	if err != nil {
		return nil, err
	}
	f, err := os.OpenFile(c.operationPath(),
		os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil, ErrInProgress
		}
		return nil, fmt.Errorf("update: could not record operation state: %w", err)
	}
	record := append(raw, '\n')
	if _, err := f.Write(record); err != nil {
		_ = f.Close()
		c.clearOperationOwned(record)
		return nil, err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		c.clearOperationOwned(record)
		return nil, err
	}
	if err := f.Close(); err != nil {
		c.clearOperationOwned(record)
		return nil, err
	}
	if err := syncDir(c.installDir()); err != nil {
		c.clearOperationOwned(record)
		return nil, err
	}
	// Release removes only THIS operation's record: if it
	// expired and another operation took the guard meanwhile,
	// the old owner's release must not lift the new guard.
	return func() { c.clearOperationIf(record) }, nil
}

// clearOperation removes the guard record currently on disk
// (operation finished). It snapshots first and deletes only
// that exact record, never a successor's.
func (c *Checker) clearOperation() {
	if raw, err := os.ReadFile(c.operationPath()); err == nil {
		c.clearOperationIf(raw)
	}
}

// clearOperationIf atomically compare-and-deletes the guard:
// rename it aside (one winner), verify the renamed bytes are
// exactly the record the caller decided to clear, and only
// then delete. A different (fresh) record grabbed by mistake
// is linked back untouched. Plain read-compare-remove left a
// window where a new guard could be created and then removed
// by the stale clearer.
func (c *Checker) clearOperationIf(expected []byte) bool {
	return c.clearOperationMatching(func(got []byte) bool {
		return bytes.Equal(got, expected)
	})
}

// clearOperationOwned is clearOperationIf for a record this
// process just created and may have only partially written.
func (c *Checker) clearOperationOwned(record []byte) {
	c.clearOperationMatching(func(got []byte) bool {
		return bytes.HasPrefix(record, got)
	})
}

func (c *Checker) clearOperationMatching(match func([]byte) bool) bool {
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return false
	}
	trash := c.operationPath() + ".clearing-" +
		hex.EncodeToString(rnd[:])
	if err := os.Rename(c.operationPath(), trash); err != nil {
		return false // already gone or replaced-and-removed
	}
	got, err := os.ReadFile(trash)
	if err == nil && match(got) {
		_ = os.Remove(trash)
		_ = syncDir(c.installDir())
		return true
	}
	// Not the record we meant to clear: put it back without
	// clobbering anything created in the meantime. Link fails
	// if a third guard already appeared; that newer guard is
	// the live one either way, so the grabbed copy goes.
	if err := os.Link(trash, c.operationPath()); err != nil &&
		!os.IsExist(err) {
		_ = os.Rename(trash, c.operationPath())
	} else {
		_ = os.Remove(trash)
	}
	_ = syncDir(c.installDir())
	return false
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
	raw, err := os.ReadFile(c.statePath())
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
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.statePath()); err != nil {
		return err
	}
	return syncDir(c.installDir())
}

// SnapshotPrevious copies the running binary aside before an
// update. It takes the cross-process operation guard for its
// duration: a snapshot racing an apply/rollback would swap .prev
// and the checksum state under the running operation.
func (c *Checker) SnapshotPrevious(target string) error {
	release, err := c.acquireOperation("snapshot", target)
	if err != nil {
		return err
	}
	defer release()
	return c.snapshotPrevious(target)
}

func (c *Checker) snapshotPrevious(target string) error {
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
	if _, err := io.Copy(io.MultiWriter(out, hash), in); err != nil {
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
		StartedAt:      time.Now().Unix(),
		PreviousSHA256: hex.EncodeToString(hash.Sum(nil)),
	})
}

// RollbackAvailable reports whether a usable previous binary is on
// disk: present, an ELF for this architecture, and — when the
// snapshot recorded it — byte-identical to the snapshotted binary.
func (c *Checker) RollbackAvailable() bool {
	return c.verifyPreviousBinary() == nil
}

func (c *Checker) verifyPreviousBinary() error {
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
		if _, err := io.Copy(hash, f); err != nil {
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
	st, err := c.loadStateStrict()
	if err != nil {
		return // corrupt state is preserved, never overwritten
	}
	if st.TargetVersion == "" || st.Healthy || st.RolledBack {
		return
	}
	if c.current == st.PreviousVersion && st.RollbackStartedAt > 0 {
		// The previous version is back and this process (web +
		// DNS stack) is up: the rollback really succeeded.
		st.RolledBack = true
		st.Healthy = false
		st.FailedVersion = st.TargetVersion
		_ = c.saveState(st)
		c.clearOperation()
		return
	}
	if c.current != st.TargetVersion {
		return
	}
	st.Healthy = true
	st.FailedVersion = ""
	_ = c.saveState(st)
	// The target version is up healthy: the update operation
	// has really ended, so the cross-process guard lifts.
	c.clearOperation()
}

// CurrentVersion is the running build's tag.
func (c *Checker) CurrentVersion() string { return c.current }

// DecideRollback is the pure health decision: roll back when an update
// was started, never confirmed healthy, and the window has passed.
func DecideRollback(st UpdateState, now time.Time) bool {
	if st.TargetVersion == "" || st.Healthy || st.RolledBack || st.StartedAt == 0 {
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
			DecideRollback(st, time.Now()) {
			if c.clearOperationIf(raw) {
				_ = os.Remove(filepath.Join(c.installDir(), updateRequestName))
			}
		}
	}
	// Cross-process guard for the whole rollback (helper window
	// up to 1800s), not the old 10-minute in-memory window.
	release, err := c.acquireOperation("rollback", "")
	if err != nil {
		return err
	}
	started := false
	defer func() {
		if !started {
			release()
		}
	}()
	if reason := c.canApply(); reason != "" {
		return fmt.Errorf("%s", reason)
	}
	if err := c.verifyPreviousBinary(); err != nil {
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
		if err := c.writeUpdateRequest("rollback", ""); err != nil {
			return err
		}
		st.RollbackStartedAt = time.Now().Unix()
		if err := c.saveState(st); err != nil {
			return fmt.Errorf("update: rollback requested but state could not be recorded: %w", err)
		}
		started = true
		return nil
	}
	target := filepath.Join(c.installDir(), binaryName)
	// Atomic swap: stage beside the target, fsync, rename over
	// it — cp -f truncates the running binary in place and a
	// crash mid-copy leaves neither version runnable. Then
	// restart and verify the service actually stays up; the
	// state file records RolledBack only from inside the unit
	// AFTER that health check passes, never on mere launch.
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
	// Record intent, not success: RolledBack/FailedVersion are
	// set when the previous version is observed running healthy
	// (MarkRolledBackHealthy at boot), so a rollback unit that
	// fails does not burn the failed-version guard.
	st.RollbackStartedAt = time.Now().Unix()
	if err := c.saveState(st); err != nil {
		return fmt.Errorf("update: rollback started but state could not be recorded: %w", err)
	}
	started = true
	return nil
}
