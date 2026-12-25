package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Round 8 bug 3: a correctly-checksummed OLDER staged binary
// must be refused and expired, with the current binary recorded
// as applied -- the old shape installed it over the newer one.
func TestApplyStagedDowngradeRefusedExpiredAndAppliedRecorded(t *testing.T) {
	for _, stagedVersion := range []string{"1.0.0", "1.9.9"} {
		t.Run(stagedVersion, func(t *testing.T) {
			cfg := labConfig(t, nil)
			dir := t.TempDir()
			bin := filepath.Join(dir, "rmd-node")
			current := fakeELF("current-2.0.0")
			if err := os.WriteFile(bin, current, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
				t.Fatal(err)
			}
			payload := fakeELF("staged-" + stagedVersion)
			sum := sha256.Sum256(payload)
			meta, _ := json.Marshal(stagedUpdate{
				Version:  stagedVersion,
				SHA256:   hex.EncodeToString(sum[:]),
				StagedAt: time.Now().Unix(), IssuedAt: 42})
			if err := os.WriteFile(cfg.stagedUpdateBinary(), payload, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(cfg.stagedUpdateMeta(), meta, 0o644); err != nil {
				t.Fatal(err)
			}
			oldRunning := runningVersion
			runningVersion = func() string { return "2.0.0" }
			defer func() { runningVersion = oldRunning }()
			a := &stagedUpdateApplier{
				cfg: cfg, unit: "rmd-node-node1.service", binaryPath: bin,
				healthWait: time.Second, sleep: func(time.Duration) {},
				now: time.Now,
				run: func(context.Context, string, ...string) error {
					t.Fatal("systemctl must not run for a downgrade")
					return nil
				},
			}
			err := a.apply(context.Background())
			if err == nil || !strings.Contains(err.Error(), "downgrade refused") {
				t.Fatalf("downgrade error = %v", err)
			}
			if got, _ := os.ReadFile(bin); string(got) != string(current) {
				t.Fatal("current binary changed by refused downgrade")
			}
			if _, err := os.Stat(cfg.stagedUpdateMeta() + ".expired"); err != nil {
				t.Fatal("staged meta not expired:", err)
			}
			if _, err := os.Stat(cfg.stagedUpdateBinary()); !os.IsNotExist(err) {
				t.Fatal("staged binary not removed on expiry")
			}
			raw, err := os.ReadFile(cfg.appliedUpdateMeta())
			if err != nil {
				t.Fatal("applied record not written:", err)
			}
			var applied stagedUpdate
			if err := json.Unmarshal(raw, &applied); err != nil {
				t.Fatal(err)
			}
			curSum := sha256.Sum256(current)
			if applied.Version != "2.0.0" ||
				applied.SHA256 != hex.EncodeToString(curSum[:]) {
				t.Fatalf("applied = %+v, want current 2.0.0", applied)
			}
		})
	}
}

// Round 8 bug 3: staged_at=0 is not fresh forever.
func TestApplyStagedZeroStagedAtExpires(t *testing.T) {
	cfg := labConfig(t, nil)
	dir := t.TempDir()
	bin := filepath.Join(dir, "rmd-node")
	if err := os.WriteFile(bin, fakeELF("current"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := fakeELF("newer")
	sum := sha256.Sum256(payload)
	meta, _ := json.Marshal(stagedUpdate{
		Version: "9.9.9", SHA256: hex.EncodeToString(sum[:])})
	_ = os.WriteFile(cfg.stagedUpdateBinary(), payload, 0o755)
	_ = os.WriteFile(cfg.stagedUpdateMeta(), meta, 0o644)
	oldRunning := runningVersion
	runningVersion = func() string { return "1.0.0" }
	defer func() { runningVersion = oldRunning }()
	a := &stagedUpdateApplier{
		cfg: cfg, unit: "rmd-node-node1.service", binaryPath: bin,
		healthWait: time.Second, sleep: func(time.Duration) {},
		now: time.Now,
		run: func(context.Context, string, ...string) error {
			t.Fatal("systemctl must not run for expired staged update")
			return nil
		},
	}
	if err := a.apply(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "expired") {
		t.Fatalf("expiry error = %v", err)
	}
}

// Round 8 bug 10: deleted-tenant GC grace, cap and status report.
func TestTenantGCGraceCapAndReport(t *testing.T) {
	cfg := labConfig(t, nil)
	base := filepath.Join(cfg.DataDir, "tenants")
	now := time.Now()
	mk := func(name string, size int, deletedAgo time.Duration, marker bool) string {
		dir := filepath.Join(base, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "data.db"),
			make([]byte, size), 0o600); err != nil {
			t.Fatal(err)
		}
		if marker {
			stamp := strconv.FormatInt(now.Add(-deletedAgo).Unix(), 10) + "\n"
			if err := os.WriteFile(filepath.Join(dir, tenantDeletedMarker),
				[]byte(stamp), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	liveDir := mk("live", 10, 40*24*time.Hour, true)
	oldDir := mk("old", 10, 31*24*time.Hour, true)
	freshDir := mk("fresh", 10, 0, false)
	bigDir := mk("big", 4096, 2*time.Hour, true)
	smallDir := mk("small", 10, time.Hour, true)

	conn := &panelConnection{cfg: cfg, hasApplied: true}
	agent := &Agent{
		cfg:         cfg,
		connections: []*panelConnection{conn},
		tenants: map[string]*tenantRuntime{
			"live": {id: "live", tenantID: "live", conn: conn},
		},
		startedAt: now,
	}
	oldCap := tenantGCCapBytes
	tenantGCCapBytes = 1024
	defer func() { tenantGCCapBytes = oldCap }()

	report := agent.gcDeletedTenantsLocked(now)
	// old: grace expired. big: over cap (oldest-first until the
	// remaining orphan total fits). fresh+small kept.
	for _, gone := range []string{oldDir, bigDir} {
		if _, err := os.Stat(gone); !os.IsNotExist(err) {
			t.Fatalf("%s not collected", gone)
		}
	}
	for _, kept := range []string{liveDir, freshDir, smallDir} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("%s wrongly collected: %v", kept, err)
		}
	}
	if _, err := os.Stat(filepath.Join(liveDir, tenantDeletedMarker)); !os.IsNotExist(err) {
		t.Fatal("live tenant kept its deleted marker")
	}
	if _, err := os.Stat(filepath.Join(freshDir, tenantDeletedMarker)); err != nil {
		t.Fatal("fresh orphan not stamped for grace:", err)
	}
	if report.DeletedDirs != 2 || report.OrphanedDirs != 2 ||
		report.GraceDays != 30 || report.CapBytes != 1024 ||
		report.LastRunAt != now.Unix() {
		t.Fatalf("report = %+v", report)
	}
	// Status file carries the report.
	agent.writeStatusLocked()
	st, err := LoadStatus(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if st.TenantGC == nil || st.TenantGC.DeletedDirs != 2 {
		t.Fatalf("status tenant_gc = %+v", st.TenantGC)
	}
	fmt.Println("gc ok")
}
