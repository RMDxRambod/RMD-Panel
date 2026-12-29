package update

import (
	"testing"
	"time"
)

func TestRound47DownloadingPhaseNoRollback(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	st := UpdateState{TargetVersion: "1.1.3", Phase: "downloading",
		StartedAt: now.Unix() - 3600}
	if DecideRollback(st, now) {
		t.Fatal("downloading phase rolled back")
	}
	st.Phase = ""
	if !DecideRollback(st, now) {
		t.Fatal("swapped stale state did not roll back")
	}
}
