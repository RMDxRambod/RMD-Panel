package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHeartbeatWaitBackoffPendingJitter(t *testing.T) {
	interval := 30 * time.Second
	if got := heartbeatWait(interval, 0, true, nil); got != 5*time.Second {
		t.Fatalf("pending poll = %v", got)
	}
	if got := heartbeatWait(interval, 0, false, nil); got != interval {
		t.Fatalf("normal = %v", got)
	}
	// Round 65: failure wait caps at 30s (90s + the next
	// attempt's timeout exceeded the panel 120s online
	// window and delayed config/IP delivery by minutes);
	// jitter is downward-only.
	if got := heartbeatWait(interval, 1, false, nil); got != 30*time.Second {
		t.Fatalf("backoff1 = %v", got)
	}
	if got := heartbeatWait(interval, 9, false, nil); got != 30*time.Second {
		t.Fatalf("backoff cap = %v", got)
	}
	if got := heartbeatWait(300*time.Second, 1, false, nil); got > 30*time.Second {
		t.Errorf("large-interval failure wait = %v, want <=30s (round 70)", got)
	}
	if got := heartbeatWait(interval, 9, false, func() float64 { return 1 }); got > 30*time.Second {
		t.Fatalf("backoff cap+jitter = %v, want <=30s", got)
	}
	lo := heartbeatWait(interval, 0, false, func() float64 { return 0 })
	hi := heartbeatWait(interval, 0, false, func() float64 { return 1 })
	if lo >= interval || hi > interval {
		t.Fatalf("jitter range %v..%v", lo, hi)
	}
}

func TestStageUpdateChecksumAndReject(t *testing.T) {
	payload := []byte("fake-node-binary")
	sum := sha256.Sum256(payload)
	good := hex.EncodeToString(sum[:])
	srv := httptest.NewTLSServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(payload)
		}))
	defer srv.Close()
	// Point the official-asset pin at the test server for this test.
	oldRunning := runningVersion
	runningVersion = func() string { return "1.0.0" }
	defer func() { runningVersion = oldRunning }()
	oldPrefix := officialUpdatePrefix
	officialUpdatePrefix = srv.URL + "/releases/download/"
	defer func() { officialUpdatePrefix = oldPrefix }()
	official := srv.URL + "/releases/download/v1.0.30/rmd-panel-linux-amd64"
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	// A panel-supplied arbitrary URL is remote code execution on the
	// node seller's server: only official release assets may stage.
	if _, err := agent.stageUpdate(context.Background(),
		&UpdateDirective{Version: "v1.0.30", URL: "https://evil.example/rmd-panel-linux-amd64",
			SHA256: good}); err == nil ||
		!strings.Contains(err.Error(), "official") {
		t.Fatalf("foreign update URL must be rejected: %v", err)
	}
	if _, err := agent.stageUpdate(context.Background(),
		&UpdateDirective{Version: "v1.0.30", URL: official,
			SHA256: "zz"}); err == nil {
		t.Fatal("malformed sha must be rejected")
	}
	if _, err := agent.stageUpdate(context.Background(),
		&UpdateDirective{Version: "banana", URL: official,
			SHA256: good}); err == nil {
		t.Fatal("non-release version must be rejected")
	}
	// Pre-stage a verified binary: stageUpdate must accept the
	// intact staged copy without downloading.
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.stagedUpdateBinary(), payload,
		0o755); err != nil {
		t.Fatal(err)
	}
	meta := []byte(`{"version":"v1.0.30","sha256":"` + good +
		`","staged_at":1}`)
	if err := os.WriteFile(cfg.stagedUpdateMeta(), meta,
		0o644); err != nil {
		t.Fatal(err)
	}
	status, err := agent.stageUpdate(context.Background(),
		&UpdateDirective{Version: "v1.0.30", URL: official, SHA256: good})
	if err != nil || !strings.Contains(status, "staged v1.0.30") {
		t.Fatalf("staged accept: %q %v", status, err)
	}
	// Anti-downgrade: once v1.0.30 is applied, v1.0.29 (and a
	// re-push of v1.0.30) must not stage; round 22 reports the
	// neutral terminal "already on" instead of a failure note
	// the panel kept as current health forever.
	applied := []byte(`{"version":"v1.0.30","sha256":"` + good +
		`","staged_at":2}`)
	if err := os.WriteFile(cfg.appliedUpdateMeta(), applied,
		0o644); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"v1.0.29", "v1.0.30"} {
		status, err := agent.stageUpdate(context.Background(),
			&UpdateDirective{Version: v, URL: srv.URL + "/releases/download/" + v + "/rmd-panel-linux-amd64",
				SHA256: good})
		if err != nil || !strings.Contains(status, "already on") {
			t.Fatalf("downgrade to %s must be neutral already-on: %q %v", v, status, err)
		}
	}
}

func TestConfigApplyRollbackKeepsLastGood(t *testing.T) {
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, newCentralClient(""))
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	agent.mu.Lock()
	agent.cred = &Credential{NodeID: "gw-1", Credential: "x",
		Approved: true}
	agent.mu.Unlock()
	if err := agent.applyRemoteConfig(gatewayConfigV1(),
		true); err != nil {
		t.Fatal(err)
	}
	// v2 adds a tenant whose data dir is blocked by a regular file,
	// so runtime creation fails; v1 must keep serving untouched.
	blocked := filepath.Join(cfg.DataDir, "tenants", "broken-tenant")
	if err := os.MkdirAll(filepath.Dir(blocked), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(blocked, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	v2 := gatewayConfigV1()
	v2.ConfigVersion = 2
	v2.Enabled = boolPtr(false)
	v2.Tenants = append(v2.Tenants, RemoteTenant{
		TenantID: "broken-tenant", Enabled: boolPtr(true),
		Domain: "b.example.com", AllowedPlans: []string{"gaming"},
	})
	if err := agent.applyRemoteConfig(v2, true); err == nil {
		t.Fatal("broken snapshot must fail")
	}
	agent.mu.Lock()
	if agent.configVersion != 1 {
		t.Fatalf("version advanced on failed apply: %d",
			agent.configVersion)
	}
	if !agent.enabled {
		t.Fatal("enable flag changed on failed apply")
	}
	table := agent.table.Load()
	if len(table.tenants) != 2 {
		t.Fatalf("routing table mutated: %d tenants",
			len(table.tenants))
	}
	if _, ok := agent.tenants["broken-tenant"]; ok {
		t.Fatal("failed tenant runtime kept")
	}
	agent.mu.Unlock()
	// Corrupt snapshot (normalize failure) also keeps last good.
	bad := &RemoteConfig{ConfigVersion: 3, Enabled: boolPtr(true),
		Tenants: []RemoteTenant{{TenantID: "x",
			AllowedPlans: []string{"nope"}}}}
	if err := agent.applyRemoteConfig(bad, true); err == nil {
		t.Fatal("invalid plan must fail normalize")
	}
	agent.mu.Lock()
	defer agent.mu.Unlock()
	if agent.configVersion != 1 || len(agent.table.Load().tenants) != 2 {
		t.Fatal("corrupt config disturbed last good config")
	}
}

func TestRotatingWriterCapsLog(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w := &rotatingWriter{path: path, file: f, maxBytes: 100}
	for i := 0; i < 10; i++ {
		if _, err := w.Write([]byte(strings.Repeat("x", 40) +
			"\n")); err != nil {
			t.Fatal(err)
		}
	}
	_ = w.file.Close()
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("rotated log missing: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > 100 {
		t.Fatalf("log not capped: %d", info.Size())
	}
}
