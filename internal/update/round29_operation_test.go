package update

import (
	"context"
	"os"
	"strings"
	"testing"
)

// Round 29: a failed Apply restores the pre-snapshot .prev
// and state (no phantom target), and the installer script
// cap is 1MiB.
func TestRound29ApplyFailureRestoresSnapshot(t *testing.T) {
	// Checksum mismatch: Apply fails after snapshotPrevious.
	c := newTest(t, "v2.2.0", updaterServer("#!/bin/bash\n", strings.Repeat("0", 64)))
	c.run = func(string, ...string) error { t.Fatal("updater must not run"); return nil }
	// Prior rollback state that must survive untouched.
	if err := os.WriteFile(c.previousBinaryPath(), []byte("prior-prev"), 0o755); err != nil {
		t.Fatal(err)
	}
	prior := UpdateState{PreviousVersion: "v2.1.0", TargetVersion: "v2.2.0",
		StartedAt: 12345, Healthy: true, PreviousSHA256: strings.Repeat("a", 64)}
	if err := c.saveState(prior); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err == nil {
		t.Fatal("checksum mismatch Apply succeeded")
	}
	if got, err := os.ReadFile(c.previousBinaryPath()); err != nil || string(got) != "prior-prev" {
		t.Fatalf(".prev after failed Apply = %q, %v; want prior-prev", got, err)
	}
	if st := c.LoadState(); st != prior {
		t.Fatalf("state after failed Apply = %+v, want %+v", st, prior)
	}
	if _, err := os.Stat(c.previousBinaryPath() + ".pre-snapshot"); !os.IsNotExist(err) {
		t.Fatal("pre-snapshot backup left behind")
	}
	if c.InProgress() {
		t.Fatal("failed Apply left operation in progress")
	}

	// No prior snapshot at all: failed Apply leaves none.
	c2 := newTest(t, "v2.2.0", updaterServer("#!/bin/bash\n", strings.Repeat("0", 64)))
	if _, err := c2.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c2.Apply(context.Background(), "v2.2.1"); err == nil {
		t.Fatal("checksum mismatch Apply succeeded (fresh)")
	}
	if _, err := os.Stat(c2.previousBinaryPath()); !os.IsNotExist(err) {
		t.Fatal("phantom .prev after failed Apply")
	}
	if _, err := os.Stat(c2.statePath()); !os.IsNotExist(err) {
		t.Fatal("phantom update state after failed Apply")
	}
}

func TestRound29ScriptSizeCap1MiB(t *testing.T) {
	if maxScriptSize != 1<<20 {
		t.Fatalf("maxScriptSize = %d, want 1MiB", maxScriptSize)
	}
	// A >256KiB verified script now applies.
	script := "#!/bin/bash\n" + strings.Repeat("# padding\n", 40000) // ~400KiB
	c := newTest(t, "v2.2.0", updaterServer(script, ""))
	ran := false
	c.run = func(name string, args ...string) error { ran = true; return nil }
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err != nil {
		t.Fatalf("large verified script refused: %v", err)
	}
	if !ran {
		t.Fatal("updater not started for large script")
	}
}
