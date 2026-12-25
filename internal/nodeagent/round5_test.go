package nodeagent

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Corrupt usage ledger is preserved, never zeroed/overwritten.
func TestRound5CorruptUsageLedgerPreserved(t *testing.T) {
	path := filepath.Join(t.TempDir(), "usage.json")
	corrupt := []byte(`{"total_bytes":100,"days":{"2026-13-40":50}}`)
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	l, err := loadTenantUsageLedger(path)
	if err == nil || l == nil || !l.broken {
		t.Fatalf("corrupt ledger: l=%+v err=%v", l, err)
	}
	l.add(1000)
	_ = l.flushLocked(time.Now())
	got, _ := os.ReadFile(path)
	if string(got) != string(corrupt) {
		t.Fatalf("corrupt ledger overwritten: %s", got)
	}
}

func TestRound5AppliedConfigValidation(t *testing.T) {
	now := time.Now()
	future := &appliedConfig{
		ConfigVersion: 3, AppliedAt: now.Unix() + 100000,
		Config: &RemoteConfig{ConfigVersion: 3},
	}
	if err := validateAppliedConfig(future, now); err == nil {
		t.Fatal("future applied_at accepted (grace extension)")
	}
	mismatch := &appliedConfig{
		ConfigVersion: 3, AppliedAt: now.Unix(),
		Config: &RemoteConfig{ConfigVersion: 2},
	}
	if err := validateAppliedConfig(mismatch, now); err == nil {
		t.Fatal("version mismatch accepted")
	}
}
