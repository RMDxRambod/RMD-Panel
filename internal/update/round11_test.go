package update

// Round 11: systemctl/systemd-run exec is time-bounded, so a
// hung systemctl cannot hold the operation flock forever.

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRound11SystemctlTimeout(t *testing.T) {
	dir := t.TempDir()
	script := "#!/bin/sh\nsleep 30\n"
	for _, name := range []string{"systemctl", "systemd-run"} {
		if err := os.WriteFile(filepath.Join(dir, name),
			[]byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	oldSys, oldRun := systemctlTimeout, runTimeout
	systemctlTimeout = 200 * time.Millisecond
	runTimeout = 200 * time.Millisecond
	defer func() { systemctlTimeout, runTimeout = oldSys, oldRun }()

	c, err := New("RMDxRambod/RMD-Panel", "v1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := c.systemctlOut("is-active", "rmd-panel-update.service"); err == nil {
		t.Fatal("hung systemctl not timed out")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("systemctlOut took %v", elapsed)
	}
	start = time.Now()
	if err := c.run("systemd-run", "--unit=x", "true"); err == nil {
		t.Fatal("hung systemd-run not timed out")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("run took %v", elapsed)
	}
}
