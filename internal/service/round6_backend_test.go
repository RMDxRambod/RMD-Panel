package service

import (
	"fmt"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 6 bug 12: circular recent-log ring keeps order, O(1) push.
func TestRound6RecentLogsRingOrder(t *testing.T) {
	s := &StatsService{}
	for i := 0; i < 250; i++ {
		s.PushQueryLog(database.QueryLogItem{Domain: fmt.Sprintf("d%d.example", i)})
	}
	logs := s.GetRecentLogs()
	if len(logs) != 100 {
		t.Fatalf("len=%d", len(logs))
	}
	if logs[0].Domain != "d150.example" || logs[99].Domain != "d249.example" {
		t.Fatalf("order: first=%s last=%s", logs[0].Domain, logs[99].Domain)
	}
}

// Round 6 bug 10: build/restore share one ceiling; restore stores
// a pre-restore snapshot.
func TestRound6BackupSnapshotAndCap(t *testing.T) {
	if MaxBackupArchiveBytes != 64<<20 {
		t.Fatalf("cap=%d", MaxBackupArchiveBytes)
	}
	db := testDB(t)
	archive, err := BuildBackupArchive(db, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	res, err := RestoreBackupArchive(db, archive, "correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !res.PreRestoreSnapshot || res.PreRestoreSnapshotAt == 0 {
		t.Fatalf("no pre-restore snapshot reported: %+v", res)
	}
	var snap map[string]any
	if err := db.GetSetting("pre_restore_backup", &snap); err != nil || snap["archive"] == "" {
		t.Fatalf("snapshot not stored: %v %v", err, snap)
	}
	if _, err := RestoreBackupArchive(db, make([]byte, MaxBackupArchiveBytes+1), "correct horse battery"); err == nil {
		t.Fatal("oversized archive accepted")
	}
}
