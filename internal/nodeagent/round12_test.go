package nodeagent

// Round 12 regressions: staged-meta rewrite defeating expiry,
// unknown-source flood before routing, applied-config cache
// failure swallowed as a warning.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Bug 3: an unchanged staged meta must not be rewritten on
// every heartbeat (StagedAt reset defeated the 7-day expiry
// and PathChanged woke the root helper each time).
func TestRound12StagedMetaNotRewritten(t *testing.T) {
	payload := []byte("fake-node-binary")
	sum := sha256.Sum256(payload)
	good := hex.EncodeToString(sum[:])
	oldRunning := runningVersion
	runningVersion = func() string { return "1.0.0" }
	defer func() { runningVersion = oldRunning }()
	oldPrefix := officialUpdatePrefix
	officialUpdatePrefix = "https://example.invalid/releases/download/"
	defer func() { officialUpdatePrefix = oldPrefix }()

	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.stagedUpdateBinary(), payload, 0o755); err != nil {
		t.Fatal(err)
	}
	stagedAt := time.Now().Add(-8 * 24 * time.Hour).Unix()
	metaRaw, _ := json.Marshal(stagedUpdate{
		Version: "v1.0.30", SHA256: good,
		StagedAt: stagedAt, IssuedAt: 12345})
	if err := os.WriteFile(cfg.stagedUpdateMeta(), metaRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(cfg.stagedUpdateMeta(), old, old); err != nil {
		t.Fatal(err)
	}
	directive := &UpdateDirective{Version: "v1.0.30",
		URL:    "https://example.invalid/releases/download/v1.0.30/rmd-panel-linux-amd64",
		SHA256: good, IssuedAt: 12345}
	status, err := agent.stageUpdate(context.Background(), directive)
	if err != nil || !strings.Contains(status, "staged") {
		t.Fatalf("stageUpdate: %q %v", status, err)
	}
	raw, err := os.ReadFile(cfg.stagedUpdateMeta())
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != string(metaRaw) {
		t.Fatalf("meta rewritten for unchanged issuance: %s", raw)
	}
	info, err := os.Stat(cfg.stagedUpdateMeta())
	if err != nil {
		t.Fatal(err)
	}
	if !info.ModTime().Equal(old) {
		t.Fatalf("meta mtime changed (helper would wake): %v", info.ModTime())
	}
	// A fresh issuance (new IssuedAt) rewrites once, fresh.
	directive.IssuedAt = 99999
	if _, err := agent.stageUpdate(context.Background(), directive); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(cfg.stagedUpdateMeta())
	var meta stagedUpdate
	if err := json.Unmarshal(raw, &meta); err != nil {
		t.Fatal(err)
	}
	if meta.IssuedAt != 99999 || meta.StagedAt <= stagedAt {
		t.Fatalf("fresh issuance not restaged: %+v", meta)
	}
}

// Bug 9: route uses the IP index (unknown touches no tenant)
// and the global pre-route ceiling drops excess flood packets
// silently before routing.
func TestRound12RouteIPIndexAndPreRouteCap(t *testing.T) {
	tn, _, _ := round10Tenant(t)
	table := &routingTable{
		tenants:     map[string]*tenantRuntime{"t1": tn},
		order:       []string{"t1"},
		byIP:        map[string][]string{"203.0.113.1": {"t1"}},
		allowAllIDs: []string{},
	}
	if _, _, outcome := table.route("203.0.113.1", "example.com"); outcome != routeOK {
		t.Fatalf("indexed known IP outcome = %v", outcome)
	}
	if _, _, outcome := table.route("198.51.100.9", "example.com"); outcome != routeUnknown {
		t.Fatalf("unknown IP outcome = %v", outcome)
	}
	// Index is authoritative: an address absent from it does
	// not fall back to scanning every tenant.
	table.byIP = map[string][]string{}
	if _, _, outcome := table.route("203.0.113.1", "example.com"); outcome != routeUnknown {
		t.Fatalf("unindexed IP outcome = %v, want unknown (no scan)", outcome)
	}

	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	agent.table.Store(table)
	// Round 86: the flood source is unknown, so it draws
	// the unknown bucket.
	agent.preRouteUnknownLimiter.Store(newGlobalRateLimiter(0, 2))
	agent.refusedLimiter.Store(newGlobalRateLimiter(0, 100))
	gw := &gatewayDNSHandler{agent: agent}
	writes := 0
	for i := 0; i < 5; i++ {
		w := &round12Writer{remote: &net.UDPAddr{
			IP: net.ParseIP("198.51.100.9"), Port: 53000}}
		msg := new(dns.Msg)
		msg.SetQuestion("example.com.", dns.TypeA)
		gw.serve(w, msg, "")
		writes += w.writes
	}
	if writes != 2 {
		t.Fatalf("REFUSED writes = %d, want 2 (burst) then silent drops", writes)
	}
	if agent.droppedPreRoute.Load() != 3 {
		t.Fatalf("droppedPreRoute = %d, want 3", agent.droppedPreRoute.Load())
	}
}

type round12Writer struct {
	remote net.Addr
	writes int
}

func (w *round12Writer) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53}
}
func (w *round12Writer) RemoteAddr() net.Addr        { return w.remote }
func (w *round12Writer) WriteMsg(*dns.Msg) error     { w.writes++; return nil }
func (w *round12Writer) Write(b []byte) (int, error) { w.writes++; return len(b), nil }
func (w *round12Writer) Close() error                { return nil }
func (w *round12Writer) TsigStatus() error           { return nil }
func (w *round12Writer) TsigTimersOnly(bool)         {}
func (w *round12Writer) Hijack()                     {}

// Bug 14: a failed applied-config cache write is surfaced,
// kept pending, and retried until it lands.
func TestRound12PersistPendingRetry(t *testing.T) {
	cfg := labConfig(t, nil)
	cfg.DataDir = t.TempDir()
	agent := newAgent(cfg, newCentralClient(""))
	conn := agent.primary()
	conn.cfg = cfg
	// applied-config.json as a directory: the atomic rename
	// over it fails, simulating a full/read-only data dir.
	blocker := filepath.Join(cfg.DataDir, "applied-config.json")
	if err := os.MkdirAll(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	ac := &appliedConfig{ConfigVersion: 7, Enabled: true,
		Config: &RemoteConfig{ConfigVersion: 7}, AppliedAt: time.Now().Unix()}
	if err := agent.persistAppliedConfig(conn, ac); err == nil {
		t.Fatal("persist failure not reported")
	}
	conn.persistMu.Lock()
	pending := conn.pendingPersist
	conn.persistMu.Unlock()
	if pending == nil || pending.ConfigVersion != 7 {
		t.Fatalf("pending snapshot not kept: %+v", pending)
	}
	agent.mu.Lock()
	state, lastErr := conn.state, conn.lastErr
	agent.mu.Unlock()
	if state != "degraded" || lastErr == "" {
		t.Fatalf("failure not surfaced: state=%q lastErr=%q", state, lastErr)
	}
	// Retry while still blocked keeps it pending.
	if err := agent.retryPendingPersist(conn); err == nil {
		t.Fatal("retry against blocker succeeded unexpectedly")
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	if err := agent.retryPendingPersist(conn); err != nil {
		t.Fatalf("retry after unblock: %v", err)
	}
	cached, err := loadAppliedConfig(cfg)
	if err != nil || cached == nil || cached.ConfigVersion != 7 {
		t.Fatalf("cached config after retry: %+v %v", cached, err)
	}
	conn.persistMu.Lock()
	pending = conn.pendingPersist
	conn.persistMu.Unlock()
	if pending != nil {
		t.Fatal("pending not cleared after successful retry")
	}
}
