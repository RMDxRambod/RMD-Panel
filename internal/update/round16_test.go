//go:build !windows

package update

// Round 16 regressions (panel update side, item 14): a corrupt
// or far-future operation guard must not block panel updates
// for the full operation window -- let alone until a future
// timestamp plus that window.

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRound16FutureAndCorruptGuardRecovers(t *testing.T) {
	dir := t.TempDir()
	c := &Checker{dir: dir}
	guard := filepath.Join(dir, operationStateName)
	now := time.Now()

	write := func(content string, mtime time.Time) {
		t.Helper()
		if err := os.WriteFile(guard, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(guard, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}

	// Far-future started_at: previously blocked until that
	// time plus 35 minutes.
	write(fmt.Sprintf(
		`{"action":"update","tag":"v9.9.9","started_at":%d,"pid":1}`,
		now.Add(10*365*24*time.Hour).Unix()), now.Add(-time.Hour))
	if _, active := c.operationActive(now); active {
		t.Fatal("far-future guard still blocks")
	}
	if _, err := os.Stat(guard); !os.IsNotExist(err) {
		t.Fatalf("far-future guard not cleared: %v", err)
	}

	// Corrupt guard with a future mtime clears immediately.
	write("{torn", now.Add(24*time.Hour))
	if _, active := c.operationActive(now); active {
		t.Fatal("corrupt future-mtime guard still blocks")
	}

	// Corrupt guard older than the claim window recovers (it
	// used to block for the full 35-minute operation window).
	write("{torn", now.Add(-10*time.Minute))
	if _, active := c.operationActive(now); active {
		t.Fatal("stale corrupt guard still blocks")
	}

	// A fresh corrupt guard still blocks briefly: something may
	// be mid-write.
	write("{torn", now)
	if _, active := c.operationActive(now); !active {
		t.Fatal("fresh corrupt guard did not block")
	}

	// A live, sane guard still blocks for its window.
	write(fmt.Sprintf(
		`{"action":"update","tag":"v9.9.9","started_at":%d,"pid":1}`,
		now.Add(-time.Minute).Unix()), now)
	if _, active := c.operationActive(now); !active {
		t.Fatal("live guard did not block")
	}

	// Small clock skew (started slightly in the future) is a
	// live operation, not corruption.
	write(fmt.Sprintf(
		`{"action":"installer","started_at":%d,"pid":1}`,
		now.Add(time.Minute).Unix()), now)
	if _, active := c.operationActive(now); !active {
		t.Fatal("small-skew guard did not block")
	}
}
