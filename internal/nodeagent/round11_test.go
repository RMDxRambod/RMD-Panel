package nodeagent

// Round 11 regressions: alias-symlink multi-panel isolation,
// lock-free snapshot routing, GC staging claim + throttle,
// chunked-download disk guard, staged-meta rewrite.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Bug 6: panel B's data_dir through an alias symlink inside
// the instance resolves inside panel A's data_dir; lexical
// overlap checks missed it.
func TestRound11AliasSymlinkPanelOverlapRejected(t *testing.T) {
	dir := t.TempDir()
	inst := filepath.Join(dir, "inst")
	if err := os.MkdirAll(filepath.Join(inst, "data", "panels", "a"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(inst, "data", "panels", "a"),
		filepath.Join(inst, "data", "alias")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	ports := freeTCPPorts(t, 3)
	fields := map[string]any{
		"mode": "gateway", "bind_ip": "127.0.0.1",
		"dns_port": ports[0], "http_port": ports[1],
		"https_port":              ports[2],
		"game_chat_tls_port":      -1,
		"game_chat_xmpp_port":     -1,
		"riot_rtm_port":           -1,
		"riot_patcher_port":       -1,
		"allow_nonstandard_ports": true,
		"data_dir":                filepath.Join(inst, "data"),
		"panels": []map[string]any{
			{"name": "a", "panel_url": "https://a.example.com",
				"data_dir": filepath.Join(inst, "data", "panels", "a")},
			{"name": "b", "panel_url": "https://b.example.com",
				"data_dir": filepath.Join(inst, "data", "alias", "sub")},
		},
	}
	raw, _ := json.Marshal(fields)
	path := filepath.Join(inst, "node.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInstanceConfig(path); err == nil ||
		!strings.Contains(err.Error(), "share data_dir") {
		t.Fatalf("alias overlap not rejected: %v", err)
	}
}

// Bug 9: routing takes no publish lock; a tenant publish in
// progress (or a writer queued on it) does not stall route().
func TestRound11RouteDoesNotBlockOnPublishLock(t *testing.T) {
	tn, _, _ := round10Tenant(t)
	table := &routingTable{
		tenants: map[string]*tenantRuntime{"t1": tn},
		order:   []string{"t1"},
	}
	tn.publishMu.Lock()
	defer tn.publishMu.Unlock()
	done := make(chan routeOutcome, 1)
	go func() {
		_, _, outcome := table.route("203.0.113.1", "example.com")
		done <- outcome
	}()
	select {
	case outcome := <-done:
		if outcome != routeOK {
			t.Fatalf("route outcome = %v, want OK", outcome)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("route blocked on publishMu")
	}
	// Portal-registered IP appears in the routing snapshot.
	tn.noteRegisteredIP(&database.Client{ID: "c9", Enabled: true, AllowedIPs: []string{"203.0.113.99"}})
	if c := tn.registeredClient("203.0.113.99"); c == nil || c.ID != "c9" {
		t.Fatalf("portal IP not in routing snapshot: %+v", c)
	}
}

// Bug 4/11: GC never collects a staging tenant directory,
// and sweeps are throttled off the heartbeat path.
func TestRound11GCStagingClaimAndThrottle(t *testing.T) {
	cfg := labConfig(t, nil)
	base := filepath.Join(cfg.DataDir, "tenants")
	orphan := filepath.Join(base, "orphan")
	if err := os.MkdirAll(orphan, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	stamp := strconv.FormatInt(now.Add(-40*24*time.Hour).Unix(), 10) + "\n"
	if err := os.WriteFile(filepath.Join(orphan, tenantDeletedMarker),
		[]byte(stamp), 0o600); err != nil {
		t.Fatal(err)
	}
	conn := &panelConnection{cfg: cfg, hasApplied: true}
	agent := &Agent{cfg: cfg, connections: []*panelConnection{conn},
		tenants: map[string]*tenantRuntime{}, startedAt: now}
	agent.markStagingTenant(orphan)
	report := agent.gcDeletedTenants(now)
	if report.DeletedDirs != 0 {
		t.Fatalf("staging tenant collected: %+v", report)
	}
	if _, err := os.Stat(orphan); err != nil {
		t.Fatalf("staging dir gone: %v", err)
	}
	agent.unmarkStagingTenant(orphan)
	// Throttled: an immediate second sweep is a no-op report.
	report = agent.gcDeletedTenants(now.Add(time.Minute))
	if report.DeletedDirs != 0 {
		t.Fatalf("throttled sweep deleted: %+v", report)
	}
	// After the interval it collects.
	report = agent.gcDeletedTenants(now.Add(2 * time.Hour))
	if report.DeletedDirs != 1 {
		t.Fatalf("expired orphan not collected after interval: %+v", report)
	}
}

// Bug 10: chunked body + low free disk aborts non-retryable
// and removes the partial instead of filling the disk.
func TestRound11ChunkedDownloadDiskGuard(t *testing.T) {
	oldBase := updateRetryBase
	updateRetryBase = time.Millisecond
	defer func() { updateRetryBase = oldBase }()
	oldFree := freeDiskBytesFn
	freeDiskBytesFn = func(string) int64 { return updateDiskMargin + 1024 }
	defer func() { freeDiskBytesFn = oldFree }()

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			flusher, _ := w.(http.Flusher)
			_, _ = w.Write(make([]byte, 2<<20))
			if flusher != nil {
				flusher.Flush() // chunked: no Content-Length
			}
		}))
	defer srv.Close()
	agent := &Agent{cfg: &InstanceConfig{DataDir: t.TempDir()}}
	want := strings.Repeat("a", 64)
	_, err := agent.downloadUpdateBinary(context.Background(),
		srv.Client(), srv.URL, want)
	if err == nil || !strings.Contains(err.Error(), "disk") {
		t.Fatalf("chunked low-disk download not refused: %v", err)
	}
	if calls.Load() != 1 {
		t.Fatalf("ENOSPC retried: %d calls", calls.Load())
	}
	entries, _ := os.ReadDir(agent.cfg.DataDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".part-") {
			t.Fatalf("partial kept after ENOSPC: %s", e.Name())
		}
	}
}

// Bug 10: verified staged binary with missing/corrupt meta
// gets meta rewritten, no re-download.
func TestRound11StagedMetaRewriteNoDownload(t *testing.T) {
	payload := []byte("fake-node-binary")
	sum := sha256.Sum256(payload)
	good := hex.EncodeToString(sum[:])
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			_, _ = w.Write(payload)
		}))
	defer srv.Close()
	oldRunning := runningVersion
	runningVersion = func() string { return "1.0.0" }
	defer func() { runningVersion = oldRunning }()
	oldPrefix := officialUpdatePrefix
	officialUpdatePrefix = srv.URL + "/releases/download/"
	defer func() { officialUpdatePrefix = oldPrefix }()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.stagedUpdateBinary(), payload, 0o755); err != nil {
		t.Fatal(err)
	}
	// No meta at all (metadata write failed after download).
	status, err := agent.stageUpdate(context.Background(),
		&UpdateDirective{Version: "v1.0.30",
			URL:    srv.URL + "/releases/download/v1.0.30/rmd-panel-linux-amd64",
			SHA256: good})
	if err != nil || !strings.Contains(status, "staged") {
		t.Fatalf("stageUpdate: %q %v", status, err)
	}
	if calls.Load() != 0 {
		t.Fatalf("re-downloaded despite verified staged binary: %d calls", calls.Load())
	}
	if _, err := os.Stat(cfg.stagedUpdateMeta()); err != nil {
		t.Fatalf("meta not rewritten: %v", err)
	}
}
