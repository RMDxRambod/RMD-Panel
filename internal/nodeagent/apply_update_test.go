package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeELF(payload string) []byte {
	hdr := make([]byte, 20)
	hdr[0], hdr[1], hdr[2], hdr[3] = 0x7f, 'E', 'L', 'F'
	hdr[18] = 62
	return append(hdr, payload...)
}

func stageForApply(t *testing.T, cfg *InstanceConfig, payload []byte) string {
	t.Helper()
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if len(payload) < 20 || payload[0] != 0x7f {
		hdr := make([]byte, 20)
		hdr[0], hdr[1], hdr[2], hdr[3] = 0x7f, 'E', 'L', 'F'
		hdr[18] = 62 // x86-64; tests run on amd64 CI
		payload = append(hdr, payload...)
	}
	sum := sha256.Sum256(payload)
	meta, _ := json.Marshal(stagedUpdate{
		Version: "9.9.9", SHA256: hex.EncodeToString(sum[:]),
		StagedAt: time.Now().Unix()})
	if err := os.WriteFile(cfg.stagedUpdateBinary(), payload, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.stagedUpdateMeta(), meta, 0o644); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sum[:])
}

func writeFreshStatus(t *testing.T, cfg *InstanceConfig) {
	t.Helper()
	now := time.Now().Unix()
	st := Status{InstanceID: "x", Mode: cfg.Mode, State: "serving",
		Version: "v9.9.9", StartedAt: now, UpdatedAt: now}
	if err := writeJSON0600(cfg.statusPath(), &st); err != nil {
		t.Fatal(err)
	}
}

func TestApplyStagedUpdateSuccessAndRollback(t *testing.T) {
	cfg := labConfig(t, nil)
	dir := t.TempDir()
	bin := filepath.Join(dir, "rmd-node")
	if err := os.WriteFile(bin, fakeELF("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	stageForApply(t, cfg, []byte("new-binary"))
	restarts := 0
	a := &stagedUpdateApplier{
		cfg: cfg, unit: "rmd-node-node1.service", binaryPath: bin,
		healthWait: 5 * time.Second, sleep: func(time.Duration) {},
		now: time.Now,
		run: func(_ context.Context, name string, args ...string) error {
			if len(args) > 0 && args[0] == "restart" {
				restarts++
				writeFreshStatus(t, cfg)
				return nil
			}
			if len(args) > 0 && args[0] == "is-active" {
				return nil
			}
			return fmt.Errorf("not failed")
		},
	}
	if err := a.apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(bin); !strings.HasSuffix(string(got), "new-binary") {
		t.Fatalf("binary after update = %q", got)
	}
	if got, _ := os.ReadFile(bin + ".prev"); !strings.HasSuffix(string(got), "old-binary") {
		t.Fatalf("prev binary = %q", got)
	}
	if _, err := os.Stat(cfg.stagedUpdateMeta()); !os.IsNotExist(err) {
		t.Fatal("staged meta not cleared after success")
	}
	if restarts != 1 {
		t.Fatalf("restarts = %d, want 1", restarts)
	}

	// Rollback: first restart health fails (service failed), second
	// (rolled-back) restart is healthy.
	stageForApply(t, cfg, []byte("broken-binary"))
	restarts = 0
	a.run = func(_ context.Context, name string, args ...string) error {
		if len(args) > 0 && args[0] == "restart" {
			restarts++
			writeFreshStatus(t, cfg)
			return nil
		}
		if len(args) > 0 && args[0] == "is-active" {
			if restarts == 1 {
				return fmt.Errorf("inactive")
			}
			return nil
		}
		if len(args) > 0 && args[0] == "is-failed" && restarts == 1 {
			return nil
		}
		return fmt.Errorf("not failed")
	}
	err := a.apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("rollback error = %v", err)
	}
	if got, _ := os.ReadFile(bin); !strings.HasSuffix(string(got), "new-binary") {
		t.Fatalf("binary after rollback = %q, want previous good", got)
	}
	if _, err := os.Stat(cfg.stagedUpdateMeta() + ".failed"); err != nil {
		t.Fatal("failed meta not parked for inspection")
	}
	if restarts != 2 {
		t.Fatalf("restarts = %d, want 2", restarts)
	}
}

func TestApplyStagedUpdateChecksumAndUnitGuard(t *testing.T) {
	cfg := labConfig(t, nil)
	dir := t.TempDir()
	bin := filepath.Join(dir, "rmd-node")
	if err := os.WriteFile(bin, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	stageForApply(t, cfg, []byte("new"))
	if err := os.WriteFile(cfg.stagedUpdateBinary(),
		[]byte("corrupt"), 0o755); err != nil {
		t.Fatal(err)
	}
	a := &stagedUpdateApplier{
		cfg: cfg, unit: "rmd-node-node1.service", binaryPath: bin,
		healthWait: time.Second, sleep: func(time.Duration) {},
		now: time.Now,
		run: func(context.Context, string, ...string) error {
			t.Fatal("systemctl must not run on checksum mismatch")
			return nil
		},
	}
	if err := a.apply(context.Background()); err == nil ||
		!strings.Contains(err.Error(), "checksum") {
		t.Fatalf("checksum error = %v", err)
	}
	if got, _ := os.ReadFile(bin); string(got) != "old" {
		t.Fatal("binary changed on checksum mismatch")
	}
	a.unit = "other-panel.service"
	if err := a.apply(context.Background()); err == nil {
		t.Fatal("foreign unit accepted")
	}
}

func TestRemoteConfigPlanDefinitionsAndClientCap(t *testing.T) {
	cfg := &RemoteConfig{ConfigVersion: 1, Tenants: []RemoteTenant{{
		TenantID: "t1", AllowedPlans: []string{"gaming"},
		PlanDefinitions: map[string][]string{
			"gaming": {"enable_discord", "enable_riot", "enable_discord"},
		},
		Clients: []RemoteClient{{
			ID: "c1", ProfilePlan: "gaming", MaxClients: 2,
			AllowedIPs: []string{"203.0.113.1", "203.0.113.2"},
		}},
	}}}
	norm, err := cfg.normalize("t1", ModeGateway)
	if err != nil {
		t.Fatal(err)
	}
	// Gaming-only: the social key is stripped, duplicates collapse.
	defs := norm.tenants[0].PlanDefinitions["gaming"]
	if len(defs) != 1 || defs[0] != "enable_riot" {
		t.Fatalf("definitions not canonicalised gaming-only: %v", defs)
	}
	// Over-cap IPs are truncated with a warning, snapshot applies.
	cfg.Tenants[0].Clients[0].AllowedIPs = append(
		cfg.Tenants[0].Clients[0].AllowedIPs, "203.0.113.3")
	normCap, err := cfg.normalize("t1", ModeGateway)
	if err != nil {
		t.Fatalf("over-cap error = %v", err)
	}
	if got := normCap.tenants[0].Clients[0].AllowedIPs; len(got) != 2 {
		t.Fatalf("over-cap IPs not truncated: %v", got)
	}
	// Always-locked category in definitions is rejected whole.
	cfg.Tenants[0].Clients[0].AllowedIPs =
		cfg.Tenants[0].Clients[0].AllowedIPs[:2]
	cfg.Tenants[0].PlanDefinitions["gaming"] = []string{"enable_ai"}
	if _, err := cfg.normalize("t1", ModeGateway); err == nil {
		t.Fatal("always-locked definition accepted")
	}
}
