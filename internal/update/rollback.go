package update

import (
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

// SnapshotPrevious copies the running binary aside before an update.
// Best-effort in Apply: a snapshot failure must not block update.sh,
// which has its own backup.
func (c *Checker) SnapshotPrevious(target string) error {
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
		return
	}
	if c.current != st.TargetVersion {
		return
	}
	st.Healthy = true
	st.FailedVersion = ""
	_ = c.saveState(st)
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
	if c.InProgress() {
		return ErrInProgress
	}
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
			"mv -f \"$staged\" %q; systemctl restart %s; sleep 5; "+
			"systemctl is-active --quiet %s",
		filepath.Join(c.installDir(), ".rollback.XXXXXX"),
		c.previousBinaryPath(), target, serviceName, serviceName)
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
	return nil
}
