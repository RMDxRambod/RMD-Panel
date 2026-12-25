package service

// Round 12: pre-restore append atomicity (orphan sweep,
// prune only after index commit) and backup size ceiling
// enforced before the RAM copies.

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestRound12PreRestoreOrphanSweep(t *testing.T) {
	db := testDB(t)
	appendSnap := func(archive string) string {
		t.Helper()
		backupMu.Lock()
		defer backupMu.Unlock()
		id, _, _, _, err := appendPreRestoreSnapshotLocked(
			db, time.Now().Unix(), []byte(archive))
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	id1 := appendSnap("archive-one")
	_ = appendSnap("archive-two")

	// Simulate crashes: an intent whose record never reached
	// the index, and a GC entry whose delete never ran.
	for _, orphan := range []string{"orphan-intent", "orphan-gc"} {
		if err := db.SetSetting(preRestoreRecordKey(orphan),
			preRestoreSnapshotRecord{ID: orphan, Archive: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetSetting(preRestoreIntentKey, "orphan-intent"); err != nil {
		t.Fatal(err)
	}
	if err := db.SetSetting(preRestoreGCKey, []string{"orphan-gc", id1}); err != nil {
		t.Fatal(err)
	}
	snaps := ListPreRestoreSnapshots(db)
	if len(snaps) != 2 {
		t.Fatalf("snapshots after sweep = %d, want 2", len(snaps))
	}
	for _, orphan := range []string{"orphan-intent", "orphan-gc"} {
		var rec preRestoreSnapshotRecord
		_ = db.GetSetting(preRestoreRecordKey(orphan), &rec)
		if rec.Archive != "" {
			t.Fatalf("orphan record %s not swept", orphan)
		}
	}
	// A GC/intent id that IS in the index committed: its
	// record must survive the sweep.
	if _, _, err := PreRestoreSnapshotArchive(db, id1); err != nil {
		t.Fatalf("live snapshot swept: %v", err)
	}
	// Bookkeeping cleared.
	var intent string
	_ = db.GetSetting(preRestoreIntentKey, &intent)
	var gc []string
	_ = db.GetSetting(preRestoreGCKey, &gc)
	if intent != "" || len(gc) != 0 {
		t.Fatalf("bookkeeping not cleared: intent=%q gc=%v", intent, gc)
	}
}

func TestRound12PreRestorePruneAfterCommit(t *testing.T) {
	db := testDB(t)
	var ids []string
	for i := 0; i < MaxPreRestoreSnapshots+2; i++ {
		backupMu.Lock()
		id, _, _, _, err := appendPreRestoreSnapshotLocked(
			db, time.Now().Unix(), []byte(strings.Repeat("x", 512)))
		backupMu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if got := len(ListPreRestoreSnapshots(db)); got != MaxPreRestoreSnapshots {
		t.Fatalf("count = %d, want %d", got, MaxPreRestoreSnapshots)
	}
	// Pruned oldest records are really gone, kept ones readable.
	for _, id := range ids[:2] {
		var rec preRestoreSnapshotRecord
		_ = db.GetSetting(preRestoreRecordKey(id), &rec)
		if rec.Archive != "" {
			t.Fatalf("pruned record %s still stored", id)
		}
	}
	for _, id := range ids[2:] {
		if _, _, err := PreRestoreSnapshotArchive(db, id); err != nil {
			t.Fatalf("kept snapshot %s unreadable: %v", id, err)
		}
	}
}

func TestRound12BackupSizeCeilingEarly(t *testing.T) {
	// Limited marshal aborts at the budget.
	big := json.RawMessage(`"` + strings.Repeat("a", maxBackupPlainBytes+1) + `"`)
	_, err := marshalBackupPayloadLimited(backupPayload{
		Settings: map[string]json.RawMessage{"subscription_logo": big},
	})
	if !errors.Is(err, errBackupTooLarge) {
		t.Fatalf("limited marshal err = %v, want errBackupTooLarge", err)
	}
	// Build fails with the clear error when settings alone
	// exceed the budget, before sealing/base64 copies.
	db := testDB(t)
	if err := db.SetSetting("subscription_logo", map[string]any{
		"data": strings.Repeat("b", maxBackupPlainBytes+1),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := BuildBackupArchive(db, "long-enough-passphrase"); !errors.Is(err, errBackupTooLarge) {
		t.Fatalf("build err = %v, want errBackupTooLarge", err)
	}
}
