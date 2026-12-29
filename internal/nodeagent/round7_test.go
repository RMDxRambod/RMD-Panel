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
	"sync"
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
//
// The two halves are pinned separately because one free-running
// sequence cannot assert an exact download count: directives
// issued back-to-back are not atomic w.r.t. the worker, so on a
// loaded machine the worker may legitimately start (and finish)
// an intermediate directive before the next one arrives, or may
// not have started the first download at all before it is
// superseded in the pending slot. Both are correct latest-wins
// behaviour; only the count was timing-dependent (CI flake).
func TestUpdateStagingLatestDirectiveWins(t *testing.T) {
	// The staged binary must pass the ELF check in stageUpdate.
	elf := make([]byte, 64)
	elf[0], elf[1], elf[2], elf[3] = 0x7f, 'E', 'L', 'F'
	elf[18] = 62
	elfSum := sha256.Sum256(elf)
	elfGood := hex.EncodeToString(elfSum[:])
	var downloads atomic.Int32
	slowEntered := make(chan struct{})
	slowCancelled := make(chan struct{})
	var enteredOnce, cancelledOnce sync.Once
	srv2 := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			downloads.Add(1)
			if strings.Contains(r.URL.Path, "v1.0.30") {
				// Slow first download: must be cancelled by the
				// newer directive, not queued ahead of it.
				enteredOnce.Do(func() { close(slowEntered) })
				select {
				case <-r.Context().Done():
					cancelledOnce.Do(func() { close(slowCancelled) })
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

	mk := func(version string, issued int64) *UpdateDirective {
		return &UpdateDirective{
			Version: version,
			URL: srv2.URL + "/releases/download/v" + version +
				"/rmd-panel-linux-amd64",
			SHA256: elfGood, IssuedAt: issued,
		}
	}
	waitStaged := func(agent *Agent, version string) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for {
			agent.mu.Lock()
			status := agent.updateStatus
			agent.mu.Unlock()
			if strings.HasPrefix(status, "staged "+version) {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("update status = %q, want staged %s (latest)",
					status, version)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	// No worker goroutine may outlive the test: it reads the
	// package-level seams above, which the defers restore while
	// a shuffled suite runs the next test.
	waitGateIdle := func(agent *Agent) {
		t.Helper()
		gate := updateGateFor(agent)
		deadline := time.Now().Add(10 * time.Second)
		for {
			gate.mu.Lock()
			running := gate.running
			gate.mu.Unlock()
			if !running {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal("update worker never went idle")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	// Phase 1: a download provably in flight (the handler has
	// been entered, not merely given time to start) is cancelled
	// by the newer directive, which then stages.
	agent := newAgent(labConfig(t, nil), newCentralClient(""))
	agent.maybeStageUpdate(mk("1.0.30", 1))
	select {
	case <-slowEntered:
	case <-time.After(10 * time.Second):
		t.Fatal("first download never reached the server")
	}
	agent.maybeStageUpdate(mk("1.0.32", 2)) // latest wins
	waitStaged(agent, "1.0.32")
	waitGateIdle(agent)
	select {
	case <-slowCancelled:
	case <-time.After(10 * time.Second):
		t.Fatal("in-flight download was not cancelled")
	}
	// Downloads: cancelled 1.0.30 + staged 1.0.32, exactly.
	if got := downloads.Load(); got != 2 {
		t.Fatalf("downloads = %d, want 2 (cancelled + latest)", got)
	}

	// Phase 2: while the worker is busy, pending directives
	// replace each other and an alternating older panel is
	// ignored, so only the newest ever downloads. The gate is
	// held in its busy state (as during phase 1's download)
	// instead of racing a live worker between directives.
	downloads.Store(0)
	agent2 := newAgent(labConfig(t, nil), newCentralClient(""))
	gate := updateGateFor(agent2)
	var cancels atomic.Int32
	gate.mu.Lock()
	gate.running = true
	gate.runningVersion = "1.0.30"
	gate.cancel = func() { cancels.Add(1) }
	gate.mu.Unlock()
	agent2.maybeStageUpdate(mk("1.0.31", 2))
	agent2.maybeStageUpdate(mk("1.0.30", 3)) // alternating panel
	agent2.maybeStageUpdate(mk("1.0.32", 4)) // latest wins
	gate.mu.Lock()
	pending := ""
	if gate.pending != nil {
		pending = gate.pending.Version
	}
	gate.mu.Unlock()
	if pending != "1.0.32" {
		t.Fatalf("pending directive = %q, want 1.0.32 (latest)", pending)
	}
	if got := cancels.Load(); got != 2 {
		t.Fatalf("in-flight cancels = %d, want 2 (1.0.31 and 1.0.32)", got)
	}
	go agent2.updateWorker(gate)
	waitStaged(agent2, "1.0.32")
	waitGateIdle(agent2)
	// Only the latest downloaded; the superseded 1.0.31 and the
	// alternating 1.0.30 never did.
	if got := downloads.Load(); got != 1 {
		t.Fatalf("downloads = %d, want 1 (latest only)", got)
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
