package update

import "testing"

// Round 3: after a rollback, the automatic updater must not
// re-apply the failed version (install/rollback loop); a newer
// release is unaffected, and a still-pending unhealthy target is
// also blocked.
func TestAutoUpdateBlockedAfterRollback(t *testing.T) {
	dir := t.TempDir()
	c := &Checker{current: "v1.0.0", dir: dir}
	if err := c.saveState(UpdateState{
		PreviousVersion: "v1.0.0", TargetVersion: "v2.0.0",
		RolledBack: true, FailedVersion: "v2.0.0",
	}); err != nil {
		t.Fatal(err)
	}
	if !c.AutoUpdateBlocked("v2.0.0") {
		t.Fatal("rolled-back version not blocked for auto-update")
	}
	if c.AutoUpdateBlocked("v2.0.1") {
		t.Fatal("newer release wrongly blocked")
	}
	// Pending unhealthy target (rollback decision not landed yet).
	if err := c.saveState(UpdateState{
		PreviousVersion: "v1.0.0", TargetVersion: "v2.0.0", StartedAt: 1,
	}); err != nil {
		t.Fatal(err)
	}
	if !c.AutoUpdateBlocked("v2.0.0") {
		t.Fatal("pending unhealthy target not blocked")
	}
	// Healthy target clears the failed record.
	c.current = "v2.0.0"
	if err := c.saveState(UpdateState{
		TargetVersion: "v2.0.0", FailedVersion: "v1.9.0",
	}); err != nil {
		t.Fatal(err)
	}
	c.MarkHealthy()
	if st := c.LoadState(); !st.Healthy || st.FailedVersion != "" {
		t.Fatalf("MarkHealthy state = %+v", st)
	}
}
