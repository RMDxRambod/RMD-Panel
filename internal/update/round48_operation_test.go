package update

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Round 48: the operation guard carries id/phase/heartbeat, a
// wedged daemon-owned phase recovers on stale heartbeat, and
// the in-memory applying window no longer answers a false
// ErrInProgress after the guard cleared.

func writeGuard(t *testing.T, c *Checker, op operationState) {
	t.Helper()
	raw, err := json.Marshal(op)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.operationPath(),
		append(raw, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRound48NoFalseInProgressAfterGuardClears(t *testing.T) {
	c := helperChecker(t)
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err != nil {
		t.Fatal(err)
	}
	op, active := c.Operation()
	if !active || op.Action != "update" || op.Tag != "v2.2.1" ||
		op.Phase != PhaseWaitingHelper {
		t.Fatalf("operation status = %+v active=%v", op, active)
	}
	// Operation really ends (helper/MarkHealthy cleared the
	// guard): InProgress must answer false IMMEDIATELY and a
	// fresh Apply must not eat a false ErrInProgress from the
	// old 10-minute applyingSince window.
	c.clearOperation()
	_ = os.Remove(filepath.Join(c.dir, updateRequestName))
	if c.InProgress() {
		t.Fatal("InProgress stuck after guard cleared")
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err != nil {
		t.Fatalf("apply after guard cleared refused: %v", err)
	}
}

func TestRound48BusyErrorNamesPhaseAndTag(t *testing.T) {
	c := helperChecker(t)
	now := time.Now()
	writeGuard(t, c, operationState{
		ID: "abc123", Action: "update", Tag: "v2.2.1",
		Phase: PhaseInstalling, StartedAt: now.Add(-time.Minute).Unix(),
		UpdatedAt: now.Add(-10 * time.Second).Unix(), Heartbeat: true,
	})
	_, err := c.acquireOperation("rollback", "")
	if !errors.Is(err, ErrInProgress) {
		t.Fatalf("acquire during install = %v", err)
	}
	for _, want := range []string{"v2.2.1", PhaseInstalling, "heartbeat"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("busy error %q lacks %q", err, want)
		}
	}
	op, active := c.Operation()
	if !active || op.Phase != PhaseInstalling || !op.Heartbeat {
		t.Fatalf("operation = %+v active=%v", op, active)
	}
}

func TestRound48StaleDaemonHeartbeatRecovers(t *testing.T) {
	c := helperChecker(t)
	now := time.Now()
	stale := now.Add(-heartbeatStaleWindow - time.Minute).Unix()
	// Wedged pre-handoff owner: daemon phase, heartbeat stale.
	writeGuard(t, c, operationState{
		ID: "wedged1", Action: "update", Tag: "v2.2.1",
		Phase: PhaseDownloading, StartedAt: stale,
		UpdatedAt: stale, Heartbeat: true,
	})
	if c.InProgress() {
		t.Fatal("stale daemon heartbeat still blocks")
	}
	if _, err := os.Stat(c.operationPath()); !os.IsNotExist(err) {
		t.Fatal("stale guard not cleared")
	}
	// Shell-owned phase with a stale heartbeat must NOT
	// stale-clear: a legacy helper writes no heartbeat and a
	// long install is legitimate; operationWindow bounds it.
	writeGuard(t, c, operationState{
		ID: "shell1", Action: "update", Tag: "v2.2.1",
		Phase: PhaseInstalling, StartedAt: stale,
		UpdatedAt: stale, Heartbeat: true,
	})
	if !c.InProgress() {
		t.Fatal("installing phase stale-cleared on heartbeat")
	}
	// Legacy record (no id/phase/heartbeat) keeps the old
	// operationWindow behaviour.
	writeGuard(t, c, operationState{
		Action: "update", Tag: "v2.2.1", StartedAt: stale,
	})
	if !c.InProgress() {
		t.Fatal("legacy guard stale-cleared")
	}
	// Fresh daemon heartbeat blocks.
	writeGuard(t, c, operationState{
		ID: "live1", Action: "update", Tag: "v2.2.1",
		Phase: PhaseSnapshot, StartedAt: now.Unix(),
		UpdatedAt: now.Unix(), Heartbeat: true,
	})
	if !c.InProgress() {
		t.Fatal("live snapshot heartbeat not blocking")
	}
}

func TestRound48HeartbeatTouchAndReleaseByID(t *testing.T) {
	c := helperChecker(t)
	h, err := c.acquireOperationHandle("update", "v2.2.1", PhasePreparing)
	if err != nil {
		t.Fatal(err)
	}
	h.Touch(PhaseDownloading)
	raw, err := os.ReadFile(c.operationPath())
	if err != nil {
		t.Fatal(err)
	}
	var op operationState
	if err := json.Unmarshal(raw, &op); err != nil {
		t.Fatal(err)
	}
	if op.ID != h.id || op.Phase != PhaseDownloading ||
		!op.Heartbeat || op.UpdatedAt == 0 {
		t.Fatalf("guard after touch = %+v", op)
	}
	// Handoff turns heartbeat off (legacy helper safety) and
	// stops this process touching.
	h.Handoff(PhaseWaitingHelper)
	h.Touch(PhaseDownloading)
	raw, _ = os.ReadFile(c.operationPath())
	op = operationState{}
	_ = json.Unmarshal(raw, &op)
	if op.Phase != PhaseWaitingHelper || op.Heartbeat {
		t.Fatalf("guard after handoff = %+v", op)
	}
	// Release by ID survives the heartbeat rewrites (exact
	// bytes changed twice since acquire).
	h.Release()
	if _, err := os.Stat(c.operationPath()); !os.IsNotExist(err) {
		t.Fatal("release by id did not clear guard")
	}
	// A successor's guard is never lifted by the old record.
	h2, err := c.acquireOperationHandle("update", "v2.2.2", PhasePreparing)
	if err != nil {
		t.Fatal(err)
	}
	if c.clearOperationIf(h.record) {
		t.Fatal("old record cleared successor guard")
	}
	if !c.InProgress() {
		t.Fatal("successor guard gone")
	}
	h2.Release()
}

func TestRound48ConcurrentApplySingleFlight(t *testing.T) {
	c := helperChecker(t)
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Block the first Apply inside snapshot by holding the
	// guard flock? Simpler: mark applying directly and prove
	// the second click gets a detailed conflict, then that
	// clearing the flag (Apply returned) frees it.
	c.mu.Lock()
	c.applying = true
	c.applyingTag = "v2.2.1"
	c.applyingStarted = time.Now()
	c.mu.Unlock()
	op, active := c.Operation()
	if !active || op.Phase != PhasePreparing || op.Tag != "v2.2.1" {
		t.Fatalf("operation during apply = %+v active=%v", op, active)
	}
	if err := c.Apply(context.Background(), "v2.2.1"); !errors.Is(err, ErrInProgress) {
		t.Fatalf("concurrent apply = %v", err)
	}
	c.mu.Lock()
	c.applying = false
	c.mu.Unlock()
	if c.InProgress() {
		t.Fatal("in-process flag stuck after apply returned")
	}
}
