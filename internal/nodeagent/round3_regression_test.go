package nodeagent

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Round 3: a directive issuance that already failed health and
// rolled back is never staged again; a re-issued directive (new
// issued_at) is a deliberate retry and is not refused by the
// failed record.
func TestStageUpdateRefusesFailedIssuance(t *testing.T) {
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	sha := strings.Repeat("a", 64)
	cfg.recordFailedUpdate(stagedUpdate{
		Version: "v9.9.9", SHA256: sha, IssuedAt: 111,
	})
	status, err := agent.stageUpdate(context.Background(), &UpdateDirective{
		Version: "v9.9.9",
		URL:     "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/rmd-panel-linux-amd64",
		SHA256:  sha, IssuedAt: 111,
	})
	if err != nil || status != "failed-rolled-back:v9.9.9" {
		t.Fatalf("failed issuance staged again: status=%q err=%v", status, err)
	}
	// Same version, fresh issuance: proceeds past the failed check
	// (and then fails on download in this lab, which is fine —
	// what matters is it is not the failed-rolled-back refusal).
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, err = agent.stageUpdate(ctx, &UpdateDirective{
		Version: "v9.9.9",
		URL:     "https://github.com/RMDxRambod/RMD-Panel/releases/download/v9.9.9/rmd-panel-linux-amd64",
		SHA256:  sha, IssuedAt: 222,
	})
	if status == "failed-rolled-back:v9.9.9" {
		t.Fatalf("re-issued directive wrongly refused: %q %v", status, err)
	}
}
