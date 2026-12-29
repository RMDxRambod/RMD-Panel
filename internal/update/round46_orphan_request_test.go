package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Round 46: an orphan .update-request.json -- no operation
// record, older than claimWindow -- wedged every Apply at
// 409 (ErrInProgress) forever: acquire succeeded,
// writeUpdateRequest refused the leftover, the guard was
// released, and the next Apply hit the same file. The
// orphan is now quarantined under the operation lock; a
// fresh request, or one a running helper may still claim,
// is never touched.

func plantRequest(t *testing.T, c *Checker, age time.Duration) string {
	t.Helper()
	req := filepath.Join(c.dir, updateRequestName)
	if err := os.WriteFile(req,
		[]byte("{\"action\":\"update\",\"tag\":\"v2.2.1\"}\n"),
		0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-age)
	if err := os.Chtimes(req, old, old); err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRound46OrphanRequestQuarantinedApplyProceeds(t *testing.T) {
	c := helperChecker(t)
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Orphan: stale request, NO operation record.
	plantRequest(t, c, claimWindow+time.Minute)
	if _, err := os.Stat(c.operationPath()); !os.IsNotExist(err) {
		t.Fatal("test setup: operation record must be absent")
	}
	if err := c.Apply(context.Background(), "v2.2.1"); err != nil {
		t.Fatalf("apply wedged by orphan request: %v", err)
	}
	// The new request landed fresh; the orphan is quarantined.
	req := filepath.Join(c.dir, updateRequestName)
	info, err := os.Stat(req)
	if err != nil {
		t.Fatalf("new request missing: %v", err)
	}
	if time.Since(info.ModTime()) > time.Minute {
		t.Fatal("request file is still the stale orphan")
	}
	if _, err := os.Stat(filepath.Join(c.dir,
		orphanUpdateRequestName)); err != nil {
		t.Fatalf("orphan not quarantined: %v", err)
	}
}

func TestRound46FreshOrphanRequestNotTouched(t *testing.T) {
	c := helperChecker(t)
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	req := plantRequest(t, c, time.Second)
	if err := c.Apply(context.Background(), "v2.2.1"); !errors.Is(err, ErrInProgress) {
		t.Fatalf("fresh request apply = %v, want ErrInProgress", err)
	}
	if _, err := os.Stat(req); err != nil {
		t.Fatalf("fresh request removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(c.dir,
		orphanUpdateRequestName)); !os.IsNotExist(err) {
		t.Fatal("fresh request quarantined")
	}
}

func TestRound46StaleRequestHelperRunningNotTouched(t *testing.T) {
	c := helperChecker(t)
	if _, err := c.Check(context.Background()); err != nil {
		t.Fatal(err)
	}
	req := plantRequest(t, c, claimWindow+time.Minute)
	// Helper service running: it may claim the queued
	// request late legitimately.
	c.systemctlOut = func(args ...string) (string, error) {
		if args[0] == "is-enabled" {
			return "enabled", nil
		}
		return "active", nil // path unit AND helper service
	}
	if err := c.Apply(context.Background(), "v2.2.1"); !errors.Is(err, ErrInProgress) {
		t.Fatalf("helper-running apply = %v, want ErrInProgress", err)
	}
	if _, err := os.Stat(req); err != nil {
		t.Fatalf("queued request removed under running helper: %v", err)
	}
}
