package nodeagent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Round 21: a multi-panel gateway accepts panel-pushed updates;
// coordination is monotonic across panels so one panel pushing an
// older release cannot cancel/replace a newer in-flight update.
func TestRound21MultiPanelUpdateGateMonotonic(t *testing.T) {
	cfg, _ := multiPanelLabConfig(t, "https://alpha.example.com", "https://beta.example.com")
	agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
	if !agent.multiPanel() {
		t.Fatal("lab config is not multi-panel")
	}
	gate := updateGateFor(agent)
	gate.mu.Lock()
	gate.running = true
	gate.runningVersion = "1.0.71"
	gate.pending = &UpdateDirective{Version: "1.0.72", URL: "https://x", SHA256: strings.Repeat("a", 64)}
	gate.mu.Unlock()

	// Older directive from the other panel: ignored, nothing moves.
	agent.maybeStageUpdate(&UpdateDirective{
		Version: "1.0.70", URL: "https://x", SHA256: strings.Repeat("b", 64), IssuedAt: 9,
	})
	gate.mu.Lock()
	pending, running := gate.pending.Version, gate.runningVersion
	gate.mu.Unlock()
	if pending != "1.0.72" || running != "1.0.71" {
		t.Fatalf("older directive disturbed gate: pending=%s running=%s", pending, running)
	}
	agent.mu.Lock()
	status := agent.updateStatus
	agent.mu.Unlock()
	if strings.Contains(status, "operator-managed") {
		t.Fatalf("operator-managed dead end returned: %q", status)
	}
}

// Round 21: a redirecting panel address is a transport error with
// the Location named, never a fail-closed credential verdict.
func TestRound21HeartbeatRedirectIsTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://www.example.com"+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer srv.Close()
	client := newCentralClient(srv.URL)
	_, err := client.Heartbeat(context.Background(),
		&Credential{Credential: "x"}, HeartbeatRequest{})
	if err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("redirect heartbeat err = %v", err)
	}
	if strings.Contains(err.Error(), "credential") && strings.Contains(err.Error(), "invalid") {
		t.Fatalf("redirect read as credential verdict: %v", err)
	}
}
