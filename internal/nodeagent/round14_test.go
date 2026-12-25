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

// Round 14 item 1: a power cut after the staged binary swap
// but before the health verdict wedged the node -- the new
// binary sat beside the OLD checksum record and the root
// helper refused to execute anything. The applier now pins
// "pending:<new>" before the swap; these tests cover the
// record shape and both interrupted-swap verdicts.

func shaHex(payload []byte) string {
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func TestRound14PendingRecordWrittenBeforeSwap(t *testing.T) {
	cfg := labConfig(t, nil)
	dir := t.TempDir()
	bin := filepath.Join(dir, "rmd-node")
	old := fakeELF("old-binary")
	if err := os.WriteFile(bin, old, 0o755); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(dir, "binary.sha256")
	if err := os.WriteFile(record, []byte(shaHex(old)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := stageForApply(t, cfg, []byte("new-binary"))
	var atRestart string
	a := &stagedUpdateApplier{
		cfg: cfg, unit: "rmd-node-node1.service", binaryPath: bin,
		shaRecord: record, healthWait: 5 * time.Second,
		sleep: func(time.Duration) {}, now: time.Now,
		run: func(_ context.Context, name string, args ...string) error {
			if len(args) > 0 && args[0] == "restart" {
				raw, _ := os.ReadFile(record)
				atRestart = string(raw)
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
	// At restart (after swap, before verdict) both lines exist.
	if !strings.Contains(atRestart, shaHex(old)+"\npending:"+want) {
		t.Fatalf("record at restart = %q, want current+pending", atRestart)
	}
	// After the healthy verdict the record collapses to one line.
	raw, _ := os.ReadFile(record)
	if string(raw) != want+"\n" {
		t.Fatalf("record after success = %q", raw)
	}
}

func interruptedSwap(t *testing.T, healthy bool) (*stagedUpdateApplier, *InstanceConfig, string, string, []byte, []byte) {
	t.Helper()
	cfg := labConfig(t, nil)
	dir := t.TempDir()
	bin := filepath.Join(dir, "rmd-node")
	old := fakeELF("old-binary")
	newBin := fakeELF("new-binary")
	// Swap already landed; .prev holds the old binary.
	if err := os.WriteFile(bin, newBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin+".prev", old, 0o755); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(dir, "binary.sha256")
	if err := os.WriteFile(record,
		[]byte(shaHex(old)+"\npending:"+shaHex(newBin)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Staged meta still live, staged long ago (power cut):
	// expiry must not park it without a health verdict.
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	meta, _ := json.Marshal(stagedUpdate{
		Version: "9.9.9", SHA256: shaHex(newBin),
		StagedAt: time.Now().Unix() - 30*24*3600})
	if err := os.WriteFile(cfg.stagedUpdateBinary(), newBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.stagedUpdateMeta(), meta, 0o644); err != nil {
		t.Fatal(err)
	}
	a := &stagedUpdateApplier{
		cfg: cfg, unit: "rmd-node-node1.service", binaryPath: bin,
		shaRecord: record, healthWait: 5 * time.Second,
		sleep: func(time.Duration) {}, now: time.Now,
		run: func(_ context.Context, name string, args ...string) error {
			if len(args) > 0 && args[0] == "restart" {
				writeFreshStatus(t, cfg)
				return nil
			}
			if len(args) > 0 && args[0] == "is-active" {
				if healthy {
					return nil
				}
				// Unhealthy until the rollback restart writes
				// a fresh status; is-active succeeds only
				// when the binary is the old one again.
				got, _ := os.ReadFile(bin)
				if string(got) == string(old) {
					return nil
				}
				return fmt.Errorf("inactive")
			}
			return fmt.Errorf("not failed")
		},
	}
	if healthy {
		writeFreshStatus(t, cfg)
	}
	return a, cfg, bin, record, old, newBin
}

func TestRound14InterruptedSwapUnhealthyRollsBack(t *testing.T) {
	a, cfg, bin, record, old, _ := interruptedSwap(t, false)
	err := a.apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("apply error = %v, want rollback", err)
	}
	if got, _ := os.ReadFile(bin); string(got) != string(old) {
		t.Fatalf("binary after rollback = %q, want old", got)
	}
	raw, _ := os.ReadFile(record)
	if string(raw) != shaHex(old)+"\n" {
		t.Fatalf("record after rollback = %q, want single old line", raw)
	}
	if _, err := os.Stat(cfg.stagedUpdateMeta() + ".failed"); err != nil {
		t.Fatal("failed meta not parked")
	}
}

func TestRound14InterruptedSwapHealthyRecordsApplied(t *testing.T) {
	a, cfg, bin, record, _, newBin := interruptedSwap(t, true)
	if err := a.apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(bin); string(got) != string(newBin) {
		t.Fatalf("binary = %q, want new", got)
	}
	raw, _ := os.ReadFile(record)
	if string(raw) != shaHex(newBin)+"\n" {
		t.Fatalf("record = %q, want single new line", raw)
	}
	if _, err := os.Stat(cfg.stagedUpdateMeta()); !os.IsNotExist(err) {
		t.Fatal("staged meta not cleared")
	}
	if _, err := os.Stat(cfg.appliedUpdateMeta()); err != nil {
		t.Fatal("applied record not written")
	}
}

// Round 14 item 5: the credential carries its panel origin so
// a lost node.json can rebuild panels[] from credential dirs.
func TestRound14CredentialPanelURLRoundTrip(t *testing.T) {
	raw, err := json.Marshal(&Credential{
		NodeID: "n1", Credential: "x", InstanceID: "i1",
		PanelURL: "https://panel.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	var back Credential
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.PanelURL != "https://panel.example.com" {
		t.Fatalf("panel_url = %q", back.PanelURL)
	}
	// Older credential files without the field still load.
	var legacy Credential
	if err := json.Unmarshal(
		[]byte(`{"node_id":"n1","credential":"x","instance_id":"i1"}`),
		&legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.PanelURL != "" {
		t.Fatalf("legacy panel_url = %q", legacy.PanelURL)
	}
}
