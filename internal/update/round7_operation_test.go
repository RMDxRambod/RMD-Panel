package update

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Round 7 bug 2: the anti-repeat window was 10 minutes in memory
// while the helper operation runs up to 1800s and the daemon
// restarts during it. The persisted operation guard must block
// Apply/Rollback/snapshot cross-process until it really ends.
func TestOperationGuardBlocksCrossProcessUntilCleared(t *testing.T) {
	c := helperChecker(t)
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err != nil {
		t.Fatal(err)
	}
	// A fresh Checker (daemon restart) on the same install dir
	// still sees the operation, long past the old 10m window.
	other := helperChecker(t)
	other.dir = c.dir
	other.applyingSince = time.Now().Add(-time.Hour)
	if !other.InProgress() {
		t.Fatal("restarted daemon lost the in-progress operation")
	}
	if err := other.SnapshotPrevious("v2.2.2"); !errors.Is(err, ErrInProgress) {
		t.Fatalf("snapshot during update = %v, want ErrInProgress", err)
	}
	if err := other.Rollback(); !errors.Is(err, ErrInProgress) {
		t.Fatalf("rollback during update = %v, want ErrInProgress", err)
	}
	// Operation ends (helper/installer cleared it): guard lifts.
	other.clearOperation()
	_ = os.Remove(filepath.Join(c.dir, updateRequestName))
	if other.InProgress() {
		t.Fatal("guard stuck after operation cleared")
	}
}

func TestOperationGuardExpiresAfterHelperWindow(t *testing.T) {
	c := helperChecker(t)
	raw, _ := json.Marshal(operationState{
		Action: "update", Tag: "v2.2.1",
		StartedAt: time.Now().Add(-operationWindow - time.Minute).Unix(),
	})
	if err := os.WriteFile(c.operationPath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if c.InProgress() {
		t.Fatal("dead operation (past 1800s helper window) still blocks")
	}
	if _, err := os.Stat(c.operationPath()); !os.IsNotExist(err) {
		t.Fatal("expired operation record not cleared")
	}
}

// Round 7 bug 6: an unclaimed request (watcher dead) must
// recover instead of wedging updates, and helperAvailable must
// require enabled+active watcher and the helper script.
func TestUnclaimedRequestRecovers(t *testing.T) {
	c := helperChecker(t)
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err != nil {
		t.Fatal(err)
	}
	req := filepath.Join(c.dir, updateRequestName)
	old := time.Now().Add(-claimWindow - time.Minute)
	if err := os.Chtimes(req, old, old); err != nil {
		t.Fatal(err)
	}
	// Helper service not running: request was never claimed, so
	// the guard recovers and a retry may proceed.
	c.systemctlOut = func(args ...string) (string, error) {
		if len(args) > 1 && args[1] == "rmd-panel-update.service" {
			return "inactive", nil
		}
		if args[0] == "is-enabled" {
			return "enabled", nil
		}
		return "active", nil
	}
	c.applyingSince = time.Time{} // daemon restarted meanwhile
	if c.InProgress() {
		t.Fatal("unclaimed request still blocks after claim window")
	}
	if _, err := os.Stat(req); !os.IsNotExist(err) {
		t.Fatal("stale unclaimed request not removed")
	}
	c.applyingSince = time.Time{}
	if err := c.Apply(context.Background(), "v2.2.1"); err != nil {
		t.Fatalf("retry after recovery refused: %v", err)
	}
}

func TestHelperAvailableRequiresEnabledActiveAndScript(t *testing.T) {
	c := helperChecker(t)
	if !c.helperAvailable() {
		t.Fatal("complete helper not available")
	}
	// Disabled watcher: unit files exist but nothing claims.
	c.systemctlOut = func(args ...string) (string, error) {
		if args[0] == "is-enabled" {
			return "disabled", nil
		}
		return "inactive", nil
	}
	if c.helperAvailable() {
		t.Fatal("disabled watcher counted as available helper")
	}
	// Enabled but not active.
	c.systemctlOut = func(args ...string) (string, error) {
		if args[0] == "is-enabled" {
			return "enabled", nil
		}
		return "inactive", nil
	}
	if c.helperAvailable() {
		t.Fatal("inactive watcher counted as available helper")
	}
	// Watcher fine, script deleted.
	c2 := helperChecker(t)
	if err := os.Remove(c2.helperExec); err != nil {
		t.Fatal(err)
	}
	if c2.helperAvailable() {
		t.Fatal("missing helper script counted as available")
	}
	// Service unit deleted.
	c3 := helperChecker(t)
	if err := os.Remove(c3.helperSvc); err != nil {
		t.Fatal(err)
	}
	if c3.helperAvailable() {
		t.Fatal("missing helper service unit counted as available")
	}
}

// Rollback supersedes a stale update operation whose target
// never became healthy (auto-rollback must not queue behind it).
func TestRollbackSupersedesUnhealthyUpdateOperation(t *testing.T) {
	c := helperChecker(t)
	if err := c.SnapshotPrevious("v2.2.1"); err != nil {
		t.Fatal(err)
	}
	// Age the update state past the health window and record a
	// still-running update operation.
	st := c.LoadState()
	st.StartedAt = time.Now().Add(-HealthWindow - time.Minute).Unix()
	if err := c.saveState(st); err != nil {
		t.Fatal(err)
	}
	release, err := c.acquireOperation("update", "v2.2.1")
	if err != nil {
		t.Fatal(err)
	}
	_ = release
	if err := c.Rollback(); err != nil {
		t.Fatalf("rollback blocked by stale update operation: %v", err)
	}
}
