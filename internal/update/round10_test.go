package update

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Bug 4: concurrent acquirers/clearers must never both hold
// the guard, and a stale owner's release must not lift a
// fresh guard (the old rename-aside clear had a window where
// the guard path was absent and a new guard could be deleted
// or a stale record restored).
func TestRound10OperationGuardAtomic(t *testing.T) {
	dir := t.TempDir()
	c := &Checker{current: "v1.0.0", dir: dir}

	// Exactly one of many concurrent acquires wins.
	const n = 16
	releases := make([]func(), n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			// Separate Checker values = separate processes.
			other := &Checker{current: "v1.0.0", dir: dir}
			releases[i], errs[i] = other.acquireOperation("update", "v1.0.1")
		}(i)
	}
	wg.Wait()
	wins := 0
	var winner func()
	for i := 0; i < n; i++ {
		if errs[i] == nil {
			wins++
			winner = releases[i]
		} else if !errors.Is(errs[i], ErrInProgress) {
			t.Fatalf("acquire error = %v, want ErrInProgress", errs[i])
		}
	}
	if wins != 1 {
		t.Fatalf("%d concurrent acquires won, want exactly 1", wins)
	}

	// Wrong-bytes compare-and-delete must not lift the guard.
	if c.clearOperationIf([]byte("stale record\n")) {
		t.Fatal("clearOperationIf with wrong bytes cleared the guard")
	}
	if _, err := c.acquireOperation("update", "v1.0.2"); !errors.Is(err, ErrInProgress) {
		t.Fatalf("guard gone after wrong-bytes clear: %v", err)
	}

	// Winner releases; a fresh acquire succeeds; the winner's
	// second (stale) release must not lift the fresh guard.
	winner()
	release2, err := c.acquireOperation("update", "v1.0.2")
	if err != nil {
		t.Fatalf("acquire after release: %v", err)
	}
	winner()
	if _, err := c.acquireOperation("update", "v1.0.3"); !errors.Is(err, ErrInProgress) {
		t.Fatalf("stale release lifted fresh guard: %v", err)
	}
	release2()
	release3, err := c.acquireOperation("update", "v1.0.3")
	if err != nil {
		t.Fatalf("acquire after second release: %v", err)
	}
	release3()
}

// Bug 20: saveState fsyncs the temp file before rename; the
// observable contract is a valid state file and no temp litter.
func TestRound10SaveStateRoundTripNoTemp(t *testing.T) {
	dir := t.TempDir()
	c := &Checker{current: "v1.0.0", dir: dir}
	st := UpdateState{
		TargetVersion: "v1.0.1", PreviousVersion: "v1.0.0",
	}
	if err := c.saveState(st); err != nil {
		t.Fatal(err)
	}
	got, err := c.loadStateStrict()
	if err != nil {
		t.Fatal(err)
	}
	if got.TargetVersion != st.TargetVersion ||
		got.PreviousVersion != st.PreviousVersion {
		t.Fatalf("state round trip = %+v", got)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("temp litter left behind: %s", filepath.Join(dir, e.Name()))
		}
	}
}
