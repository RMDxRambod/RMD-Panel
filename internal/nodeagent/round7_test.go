package nodeagent

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Round 7 bug 15: renewDue stayed true every heartbeat, so a
// failing renewal queued one issuance goroutine per heartbeat
// behind acmeMu. Single-flight + backoff must cap it at one
// running attempt and a retry delay; an explicit new seq still
// runs immediately.
func TestACMERenewSingleFlightAndBackoff(t *testing.T) {
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	var calls atomic.Int32
	release := make(chan struct{})
	agent.acmeIssue = func(domain, email string) ([]byte, []byte, error) {
		calls.Add(1)
		<-release
		return nil, nil, errors.New("ca unreachable")
	}
	agent.certNotAfter = time.Now().Add(24 * time.Hour).Unix() // renew due
	for i := 0; i < 10; i++ {
		agent.mu.Lock()
		agent.applyTransportsLocked(&RemoteTransports{
			ACMEDomain: "dns.example.com", ACMESeq: 1,
		})
		agent.mu.Unlock()
	}
	time.Sleep(100 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("issuance calls while one running = %d, want 1", got)
	}
	close(release)
	// Wait for the failure to land in the gate (backoff armed).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		gate := acmeGateFor(agent)
		gate.mu.Lock()
		armed := !gate.running && gate.failures == 1 &&
			time.Now().Before(gate.nextRetry)
		gate.mu.Unlock()
		if armed {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Renewal heartbeats during backoff start nothing.
	for i := 0; i < 5; i++ {
		agent.mu.Lock()
		agent.applyTransportsLocked(&RemoteTransports{
			ACMEDomain: "dns.example.com", ACMESeq: 1,
		})
		agent.mu.Unlock()
	}
	time.Sleep(100 * time.Millisecond)
	if got := calls.Load(); got != 1 {
		t.Fatalf("issuance calls during backoff = %d, want 1", got)
	}
	if acmeBackoff(1) != 5*time.Minute || acmeBackoff(100) != 6*time.Hour {
		t.Fatal("backoff schedule wrong")
	}
}

// Round 7 bug 15 (pair): cert/key were two WriteFiles that could
// tear. The generation pair must switch together and load.
func TestACMEpairAtomicGeneration(t *testing.T) {
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	certPEM, keyPEM := testPair1038(t)
	if err := agent.writeACMEpair(certPEM, keyPEM); err != nil {
		t.Fatal(err)
	}
	if tlsCfg, notAfter := agent.loadACMETransportCert(); tlsCfg == nil || notAfter == 0 {
		t.Fatal("stored pair does not load")
	}
	cert2, key2 := testPair1038(t)
	if err := agent.writeACMEpair(cert2, key2); err != nil {
		t.Fatal(err)
	}
	crt, key := agent.acmeCertPaths()
	if got, _ := os.ReadFile(crt); string(got) != string(cert2) {
		t.Fatal("canonical cert not switched")
	}
	if got, _ := os.ReadFile(key); string(got) != string(key2) {
		t.Fatal("canonical key not switched")
	}
	gens, _ := filepath.Glob(filepath.Join(cfg.DataDir, "acme.gen-*"))
	if len(gens) != 2 {
		t.Fatalf("generations = %d, want current+previous", len(gens))
	}
}

// Round 7 bug 16: alternating panels queued unbounded downloads.
// Latest directive wins: the in-flight download is cancelled and
// only the newest pending directive stages.
func TestUpdateStagingLatestDirectiveWins(t *testing.T) {
	// The staged binary must pass the ELF check in stageUpdate.
	elf := make([]byte, 64)
	elf[0], elf[1], elf[2], elf[3] = 0x7f, 'E', 'L', 'F'
	elf[18] = 62
	elfSum := sha256.Sum256(elf)
	elfGood := hex.EncodeToString(elfSum[:])
	var downloads atomic.Int32
	srv2 := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			downloads.Add(1)
			if strings.Contains(r.URL.Path, "v1.0.30") {
				// Slow first download: must be cancelled by the
				// newer directive, not queued ahead of it.
				select {
				case <-r.Context().Done():
				case <-time.After(10 * time.Second):
				}
				return
			}
			_, _ = w.Write(elf)
		}))
	defer srv2.Close()
	oldRunning := runningVersion
	runningVersion = func() string { return "1.0.0" }
	defer func() { runningVersion = oldRunning }()
	oldPrefix := officialUpdatePrefix
	officialUpdatePrefix = srv2.URL + "/releases/download/"
	defer func() { officialUpdatePrefix = oldPrefix }()
	oldTransport := updateTransport
	updateTransport = srv2.Client().Transport
	defer func() { updateTransport = oldTransport }()

	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	mk := func(version string, issued int64) *UpdateDirective {
		return &UpdateDirective{
			Version: version,
			URL: srv2.URL + "/releases/download/v" + version +
				"/rmd-panel-linux-amd64",
			SHA256: elfGood, IssuedAt: issued,
		}
	}
	agent.maybeStageUpdate(mk("1.0.30", 1))
	time.Sleep(150 * time.Millisecond) // first download in flight
	agent.maybeStageUpdate(mk("1.0.31", 2))
	agent.maybeStageUpdate(mk("1.0.30", 3)) // alternating panel
	agent.maybeStageUpdate(mk("1.0.32", 4)) // latest wins
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		agent.mu.Lock()
		status := agent.updateStatus
		agent.mu.Unlock()
		if strings.HasPrefix(status, "staged 1.0.32") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	agent.mu.Lock()
	status := agent.updateStatus
	agent.mu.Unlock()
	if !strings.HasPrefix(status, "staged 1.0.32") {
		t.Fatalf("update status = %q, want staged 1.0.32 (latest)", status)
	}
	// Downloads: cancelled 1.0.30 + staged 1.0.32. The superseded
	// 1.0.31/1.0.30 directives never downloaded.
	if got := downloads.Load(); got != 2 {
		t.Fatalf("downloads = %d, want 2 (cancelled + latest)", got)
	}
}

// Round 7 bug 5: the Go applier takes the same per-instance
// flock as installer/helper.
func TestInstanceLockSharedAndHeldEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("RMD_NODE_LOCK_DIR", dir)
	release, err := acquireInstanceLock("rmd-node-node1.service")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := acquireInstanceLock("rmd-node-node1.service"); err == nil {
		t.Fatal("second instance lock acquired concurrently")
	}
	// A different instance is independent.
	release2, err := acquireInstanceLock("rmd-node-node2.service")
	if err != nil {
		t.Fatalf("other instance blocked: %v", err)
	}
	release2()
	release()
	// Parent-held lock (helper/installer) skips re-acquiring.
	t.Setenv("RMD_NODE_LOCK_HELD", "1")
	release3, err := acquireInstanceLock("rmd-node-node1.service")
	if err != nil {
		t.Fatal(err)
	}
	release3()
}
