package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecideRollback(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	pending := UpdateState{PreviousVersion: "v1", TargetVersion: "v2",
		StartedAt: now.Add(-HealthWindow - time.Minute).Unix()}
	if !DecideRollback(pending, now) {
		t.Error("stale unconfirmed update should roll back")
	}
	pending.Healthy = true
	if DecideRollback(pending, now) {
		t.Error("healthy update must not roll back")
	}
	fresh := UpdateState{TargetVersion: "v2", StartedAt: now.Unix()}
	if DecideRollback(fresh, now) {
		t.Error("fresh update must not roll back")
	}
	if DecideRollback(UpdateState{}, now) {
		t.Error("no update must not roll back")
	}
}

func TestSnapshotAndRollbackAvailable(t *testing.T) {
	dir := t.TempDir()
	hdr := make([]byte, 20)
	hdr[0], hdr[1], hdr[2], hdr[3] = 0x7f, 'E', 'L', 'F'
	hdr[18] = 62
	if err := os.WriteFile(filepath.Join(dir, "rmd-panel"), append(hdr, "binary-v1"...), 0o755); err != nil {
		t.Fatal(err)
	}
	c := &Checker{current: "v1.0.0", dir: dir}
	if c.RollbackAvailable() {
		t.Fatal("rollback available before snapshot")
	}
	if err := c.SnapshotPrevious("v2.0.0"); err != nil {
		t.Fatal(err)
	}
	if !c.RollbackAvailable() {
		t.Fatal("rollback not available after snapshot")
	}
	st := c.LoadState()
	if st.PreviousVersion != "v1.0.0" || st.TargetVersion != "v2.0.0" || st.Healthy {
		t.Errorf("state = %+v", st)
	}
	// The old binary (v1) restarting after a failed update must not
	// mark the v2 update healthy, or rollback could never fire.
	c.MarkHealthy()
	if c.LoadState().Healthy {
		t.Error("old version marked the update healthy")
	}
	c.current = "v2.0.0"
	c.MarkHealthy()
	if !c.LoadState().Healthy {
		t.Error("MarkHealthy did not persist for the target version")
	}
	prev, err := os.ReadFile(filepath.Join(dir, previousBinaryName))
	if err != nil || !strings.HasSuffix(string(prev), "binary-v1") {
		t.Errorf("previous binary = %q, %v", prev, err)
	}
}
