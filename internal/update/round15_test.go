//go:build !windows

package update

// Round 15 regressions (panel update side, item 18): bounded
// state reads — an oversize or FIFO update-state file is a
// clear error and is preserved, never read unboundedly or
// silently treated as "no state".

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestRound15BoundedUpdateStateReads(t *testing.T) {
	dir := t.TempDir()
	c := &Checker{dir: dir}
	state := filepath.Join(dir, updateStateName)
	if err := os.WriteFile(state,
		[]byte(strings.Repeat("x", (64<<10)+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := c.loadStateStrict(); err == nil {
		t.Fatal("oversize update state accepted")
	}
	if err := c.StateError(); err == nil {
		t.Fatal("StateError silent on oversize state")
	}
	// Preserved, not overwritten.
	info, err := os.Stat(state)
	if err != nil || info.Size() != (64<<10)+1 {
		t.Fatalf("oversize state not preserved: %v %v", info, err)
	}

	fifo := filepath.Join(dir, "guard.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := readStateFileBounded(fifo, 64<<10)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO state file accepted")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("FIFO state file blocked the reader")
	}
}
