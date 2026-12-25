package service

import "testing"

// Round 7: pre-restore snapshots have ids, accumulate instead of
// overwriting, are downloadable/restorable, and are kept until
// confirmed.
func TestRound7PreRestoreSnapshots(t *testing.T) {
	db := testDB(t)
	const pass = "correct horse battery"
	archive, err := BuildBackupArchive(db, pass)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := RestoreBackupArchive(db, archive, pass)
	if err != nil {
		t.Fatal(err)
	}
	if res1.PreRestoreSnapshotID == "" || res1.PreRestoreSnapshotAt == 0 {
		t.Fatalf("no snapshot id/time: %+v", res1)
	}
	res2, err := RestoreBackupArchive(db, archive, pass)
	if err != nil {
		t.Fatal(err)
	}
	if res2.PreRestoreSnapshotID == "" || res2.PreRestoreSnapshotID == res1.PreRestoreSnapshotID {
		t.Fatalf("second restore overwrote snapshot: %+v vs %+v", res1, res2)
	}
	list := ListPreRestoreSnapshots(db)
	if len(list) != 2 {
		t.Fatalf("snapshots = %d, want 2 kept", len(list))
	}
	// Download the first snapshot and restore it.
	raw, info, err := PreRestoreSnapshotArchive(db, res1.PreRestoreSnapshotID)
	if err != nil || len(raw) == 0 || info.ID != res1.PreRestoreSnapshotID {
		t.Fatalf("download: %v %+v", err, info)
	}
	res3, err := RestorePreRestoreSnapshot(db, res1.PreRestoreSnapshotID, pass)
	if err != nil {
		t.Fatal(err)
	}
	// Restoring a snapshot snapshots current state too, and the
	// source snapshot survives until confirmed.
	if res3.PreRestoreSnapshotID == "" {
		t.Fatal("snapshot restore made no new snapshot")
	}
	if got := len(ListPreRestoreSnapshots(db)); got != 3 {
		t.Fatalf("snapshots after snapshot-restore = %d, want 3", got)
	}
	if err := ConfirmPreRestoreSnapshot(db, res1.PreRestoreSnapshotID); err != nil {
		t.Fatal(err)
	}
	if got := len(ListPreRestoreSnapshots(db)); got != 2 {
		t.Fatalf("snapshots after confirm = %d, want 2", got)
	}
	if err := ConfirmPreRestoreSnapshot(db, res1.PreRestoreSnapshotID); err == nil {
		t.Fatal("double confirm accepted")
	}
	if _, err := RestorePreRestoreSnapshot(db, "missing", pass); err == nil {
		t.Fatal("missing snapshot restore accepted")
	}
}
