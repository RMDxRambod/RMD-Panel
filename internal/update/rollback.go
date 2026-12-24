package update

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
	previousBinaryName = "whiteprivatedns.prev"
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
}

// AutoUpdateBlocked reports whether the AUTOMATIC updater must skip
// this candidate: it is the version that already failed and was
// rolled back, or it is the still-unhealthy pending target of an
// update whose rollback decision has not landed yet.
func (c *Checker) AutoUpdateBlocked(latest string) bool {
	if latest == "" {
		return false
	}
	st := c.LoadState()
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
	return filepath.Dir(installedBin)
}

func (c *Checker) previousBinaryPath() string {
	return filepath.Join(c.installDir(), previousBinaryName)
}

func (c *Checker) statePath() string {
	return filepath.Join(c.installDir(), updateStateName)
}

// LoadState reads the persisted update state (zero value when absent).
func (c *Checker) LoadState() UpdateState {
	var st UpdateState
	raw, err := os.ReadFile(c.statePath())
	if err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	return st
}

func (c *Checker) saveState(st UpdateState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := c.statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, c.statePath())
}

// SnapshotPrevious copies the running binary aside before an update.
// Best-effort in Apply: a snapshot failure must not block update.sh,
// which has its own backup.
func (c *Checker) SnapshotPrevious(target string) error {
	src := filepath.Join(c.installDir(), "whiteprivatedns")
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
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, c.previousBinaryPath()); err != nil {
		return err
	}
	return c.saveState(UpdateState{
		PreviousVersion: c.current, TargetVersion: target,
		StartedAt: time.Now().Unix(),
	})
}

// RollbackAvailable reports whether a previous binary is on disk.
func (c *Checker) RollbackAvailable() bool {
	info, err := os.Stat(c.previousBinaryPath())
	return err == nil && info.Size() > 0
}

// MarkHealthy confirms the running (target) version came up well. It
// only marks when this process IS the target version: after a failed
// update the old binary restarts and used to mark the update healthy,
// so the automatic rollback could never fire.
func (c *Checker) MarkHealthy() {
	st := c.LoadState()
	if st.TargetVersion == "" || st.Healthy || st.RolledBack {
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
	if !c.RollbackAvailable() {
		return fmt.Errorf("update: no previous version is stored for rollback")
	}
	st := c.LoadState()
	script := fmt.Sprintf(
		"cp -f %q %q && chmod 755 %q && systemctl restart whiteprivatedns",
		c.previousBinaryPath(),
		filepath.Join(c.installDir(), "whiteprivatedns"),
		filepath.Join(c.installDir(), "whiteprivatedns"))
	if err := c.run("systemd-run", "--unit=whiteprivatedns-rollback",
		"--collect", "--quiet", "bash", "-c", script); err != nil {
		return fmt.Errorf("update: could not start rollback: %w", err)
	}
	st.RolledBack = true
	st.Healthy = false
	if st.TargetVersion != "" {
		st.FailedVersion = st.TargetVersion
	}
	_ = c.saveState(st)
	return nil
}
