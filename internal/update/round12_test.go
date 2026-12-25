package update

// Round 12: saveState failure after the rollback request
// landed released the operation guard while the helper
// rollback was live.

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRound12RollbackGuardKeptOnSaveStateFailure(t *testing.T) {
	c := helperChecker(t)
	if err := c.SnapshotPrevious("v2.2.1"); err != nil {
		t.Fatal(err)
	}
	// saveState writes <state>.tmp then renames: a directory
	// at that path makes the save fail after the request.
	if err := os.Mkdir(filepath.Join(c.dir, updateStateName+".tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	err := c.Rollback()
	if err == nil {
		t.Fatal("rollback with failing saveState reported success")
	}
	// The request landed, so the rollback is live: the guard
	// must still be held.
	if _, err := os.Stat(filepath.Join(c.dir, operationStateName)); err != nil {
		t.Fatalf("operation guard released while rollback live: %v", err)
	}
	if _, err := os.Stat(filepath.Join(c.dir, updateRequestName)); err != nil {
		t.Fatalf("rollback request missing: %v", err)
	}
	if err := c.Rollback(); !errors.Is(err, ErrInProgress) {
		t.Fatalf("second rollback = %v, want ErrInProgress", err)
	}
}
