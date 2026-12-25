package service

import (
	"strings"
	"testing"
	"time"
)

// Round 8: pre-restore snapshots are capped by count and total
// bytes, stored as separate records, and usage is reportable.
func TestRound8PreRestoreSnapshotCaps(t *testing.T) {
	db := testDB(t)
	appendSnap := func(archive string) {
		t.Helper()
		backupMu.Lock()
		defer backupMu.Unlock()
		if _, _, _, _, err := appendPreRestoreSnapshotLocked(db, time.Now().Unix(), []byte(archive)); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < MaxPreRestoreSnapshots+3; i++ {
		appendSnap(strings.Repeat("x", 1024))
	}
	count, bytes := PreRestoreSnapshotDiskUsage(db)
	if count != MaxPreRestoreSnapshots {
		t.Fatalf("snapshot count = %d, want cap %d", count, MaxPreRestoreSnapshots)
	}
	if bytes > MaxPreRestoreSnapshotBytes {
		t.Fatalf("snapshot bytes = %d over cap", bytes)
	}
	if snaps := ListPreRestoreSnapshots(db); len(snaps) != count {
		t.Fatalf("listed %d snapshots, usage says %d", len(snaps), count)
	}
	// Byte cap: three 65MiB archives exceed 192MiB together.
	big := strings.Repeat("y", 65<<20)
	appendSnap(big)
	appendSnap(big)
	appendSnap(big)
	count, bytes = PreRestoreSnapshotDiskUsage(db)
	if bytes > MaxPreRestoreSnapshotBytes {
		t.Fatalf("after big appends bytes = %d over cap %d (count %d)", bytes, MaxPreRestoreSnapshotBytes, count)
	}
}
