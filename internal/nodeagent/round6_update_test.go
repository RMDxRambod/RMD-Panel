package nodeagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Round 6: staged update left by a power cut, usage-ledger flush
// backoff on a broken disk, and the root checksum record.

func TestApplyLockStaleAfterBootAndFreshLockRefused(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	release, err := acquireApplyLock(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireApplyLock(dir, now); err == nil ||
		!strings.Contains(err.Error(), "already being applied") {
		t.Fatalf("fresh lock second acquire = %v", err)
	}
	release()
	if _, err := os.Stat(filepath.Join(dir, ".apply-update.lock")); !os.IsNotExist(err) {
		t.Fatal("lock not released")
	}
	// A lock older than 15 minutes (crashed applier / power cut
	// without a reboot the boot check can see) is stolen.
	lockPath := filepath.Join(dir, ".apply-update.lock")
	if err := os.WriteFile(lockPath, []byte("1 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := now.Add(-16 * time.Minute)
	if err := os.Chtimes(lockPath, old, old); err != nil {
		t.Fatal(err)
	}
	release, err = acquireApplyLock(dir, now)
	if err != nil {
		t.Fatalf("stale lock not stolen: %v", err)
	}
	release()
}

func TestApplyLockReleaseDoesNotDeleteStolenLock(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	release, err := acquireApplyLock(dir, now)
	if err != nil {
		t.Fatal(err)
	}
	// Another applier stole the lock after the stale window and
	// wrote its own token; our late release must not delete it.
	lockPath := filepath.Join(dir, ".apply-update.lock")
	if err := os.WriteFile(lockPath, []byte("4242 999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	release()
	raw, err := os.ReadFile(lockPath)
	if err != nil || string(raw) != "4242 999\n" {
		t.Fatalf("stolen lock deleted/changed: %q, %v", raw, err)
	}
}

func TestUsageLedgerFlushBackoffOnBrokenDisk(t *testing.T) {
	dir := t.TempDir()
	// Ledger path under a regular file: every flush fails.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	l := &tenantUsageLedger{
		path:      filepath.Join(blocker, "usage.json"),
		days:      map[string]uint64{},
		months:    map[string]uint64{},
		lastFlush: time.Now().Add(-time.Hour),
	}
	now := time.Now()
	l.now = func() time.Time { return now }
	l.add(2 << 20) // >= 1MiB: first flush attempt fails
	if l.flushFailures != 1 {
		t.Fatalf("flushFailures = %d, want 1", l.flushFailures)
	}
	// Reports/packets inside the backoff window must not retry
	// the write+fsync under the mutex every time.
	for i := 0; i < 50; i++ {
		l.add(2 << 20)
		_ = l.snapshotAndFlush()
	}
	if l.flushFailures != 1 {
		t.Fatalf("flush retried inside backoff: failures = %d", l.flushFailures)
	}
	// After the backoff expires exactly one new attempt is made.
	now = now.Add(6 * time.Second)
	_ = l.snapshotAndFlush()
	if l.flushFailures != 2 {
		t.Fatalf("flushFailures after backoff = %d, want 2", l.flushFailures)
	}
	// Totals keep counting in memory the whole time.
	if snap := l.snapshot(); snap.Total == 0 {
		t.Fatal("in-memory totals lost during disk failure")
	}
}

func TestRecordBinarySHAValidation(t *testing.T) {
	dir := t.TempDir()
	a := &stagedUpdateApplier{shaRecord: filepath.Join(dir, "binary.sha256")}
	if err := a.recordBinarySHA("not-a-checksum"); err == nil {
		t.Fatal("malformed checksum recorded")
	}
	good := strings.Repeat("ab", 32)
	if err := a.recordBinarySHA(good); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(a.shaRecord)
	if err != nil || strings.TrimSpace(string(raw)) != good {
		t.Fatalf("record = %q, %v", raw, err)
	}
	if info, _ := os.Stat(a.shaRecord); info.Mode().Perm() != 0o600 {
		t.Fatalf("record mode = %v, want 0600", info.Mode().Perm())
	}
	// No record path (manual run) is a no-op, not an error.
	b := &stagedUpdateApplier{}
	if err := b.recordBinarySHA(good); err != nil {
		t.Fatal(err)
	}
}
