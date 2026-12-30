package nodeagent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Round 56: the persisted desired state is loadable for
// prepare() (a switched-off transport must not rebind after
// restart), and a failed desired-state write is surfaced
// instead of marking the state known over a stale file.
func TestRound56LoadTransportsDesired(t *testing.T) {
	cfg := firewallTestConfig(t)
	desired, present, err := cfg.loadTransportsDesired()
	if err != nil || present || !desired.DoH || !desired.DoT {
		t.Fatalf("missing file = %+v present=%v err=%v, want default both on, not present", desired, present, err)
	}
	raw, _ := json.Marshal(transportsDesired{DoH: false, DoT: true})
	if err := os.WriteFile(cfg.transportsDesiredPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	desired, present, err = cfg.loadTransportsDesired()
	if err != nil || !present || desired.DoH || !desired.DoT {
		t.Fatalf("stored = %+v present=%v err=%v, want doh off dot on", desired, present, err)
	}
	if err := os.WriteFile(cfg.transportsDesiredPath(), []byte("{corrupt"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := cfg.loadTransportsDesired(); err == nil {
		t.Fatal("corrupt desired file must error")
	}
}

func TestRound56PersistDesiredWriteErrorSurfaced(t *testing.T) {
	cfg := firewallTestConfig(t)
	// Make the desired path a directory so the atomic write
	// fails deterministically.
	if err := os.MkdirAll(filepath.Join(cfg.DataDir, "transports-desired.json"), 0o755); err != nil {
		t.Fatal(err)
	}
	agent := &Agent{cfg: cfg}
	agent.persistTransportsDesired(true, true)
	if agent.transportsKnown {
		t.Fatal("failed write must not mark transports known")
	}
	if agent.transportsErr == "" {
		t.Fatal("failed write must surface in transportsErr")
	}
}
