package nodeagent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Round 13 bug 9: current==want (broken binary left by a
// failed rollback) must not be recorded applied without
// health proof; meta parks as .failed.
func TestRound13CurrentEqualsWantUnhealthyNotApplied(t *testing.T) {
	cfg := labConfig(t, nil)
	dir := t.TempDir()
	bin := filepath.Join(dir, "rmd-node")
	payload := fakeELF("broken-binary")
	if err := os.WriteFile(bin, payload, 0o755); err != nil {
		t.Fatal(err)
	}
	stageForApply(t, cfg, payload) // staged == installed
	a := &stagedUpdateApplier{
		cfg: cfg, unit: "rmd-node-node1.service", binaryPath: bin,
		healthWait: time.Second, sleep: func(time.Duration) {},
		now: time.Now,
		run: func(_ context.Context, _ string, args ...string) error {
			if len(args) > 0 && args[0] == "is-active" {
				return fmt.Errorf("inactive")
			}
			return fmt.Errorf("not failed")
		},
	}
	err := a.apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not healthy") {
		t.Fatalf("err=%v", err)
	}
	if _, err := os.Stat(cfg.appliedUpdateMeta()); !os.IsNotExist(err) {
		t.Fatal("broken binary recorded as applied")
	}
	if _, err := os.Stat(cfg.stagedUpdateMeta() + ".failed"); err != nil {
		t.Fatalf("meta not parked as .failed: %v", err)
	}
}

// Round 13 bug 12: a lock with a far-future mtime is stale,
// not a permanent DoS.
func TestRound13FutureLockIsStale(t *testing.T) {
	dir := t.TempDir()
	lock := filepath.Join(dir, ".apply-update.lock")
	if err := os.WriteFile(lock, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(24 * time.Hour)
	if err := os.Chtimes(lock, future, future); err != nil {
		t.Fatal(err)
	}
	release, err := acquireApplyLock(dir, time.Now())
	if err != nil {
		t.Fatalf("future lock not stolen: %v", err)
	}
	release()
	// A fresh lock still excludes a second holder (staging
	// publish vs applier, bug 12).
	release, err = acquireApplyLock(dir, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if _, err := acquireApplyLock(dir, time.Now()); err == nil {
		t.Fatal("second acquire succeeded under held lock")
	}
}

// Round 13 bug 12: cache_size is capped.
func TestRound13CacheSizeCapped(t *testing.T) {
	cfg := labConfig(t, nil)
	cfg.CacheSize = 10_000_000
	if err := cfg.applyDefaultsAndValidate(); err != nil {
		t.Fatal(err)
	}
	if cfg.CacheSize != 200000 {
		t.Fatalf("CacheSize=%d want 200000", cfg.CacheSize)
	}
}
