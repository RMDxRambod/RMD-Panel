//go:build !windows

package nodeagent

// Round 16 regressions (node agent side):
//   - reserved instance paths for data_dir/join_code_file (item 1)
//   - corrupt staged-update meta is parked, not looped (item 5)
//   - ACME seq/domain/backoff persist; domain change without a
//     seq bump issues (item 10)
//   - bounded state reads: join code / identity / credential
//     (item 11)
//   - cached config with applied_at=0 gets a grace deadline
//     from its mtime (item 12)
//   - a config-apply failure does not swallow the corrective
//     update directive (item 13)
//   - custom log/credential/TLS containment + cert expiry
//     (item 15)

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func round16Fields(extra map[string]any) map[string]any {
	fields := map[string]any{"bind_ip": "203.0.113.10"}
	for k, v := range extra {
		fields[k] = v
	}
	return fields
}

func TestRound16ReservedDataAndJoinPaths(t *testing.T) {
	for _, dataDir := range []string{
		"certs", "certs/node.key", "backups", "bin", "logs",
		"run", "nodes", ".", "data/panels", "data/panels/node1",
		"node.json", ".rmd-node-instance",
	} {
		_, err := LoadInstanceConfig(writeInstanceConfig(t,
			round16Fields(map[string]any{"data_dir": dataDir})))
		if err == nil {
			t.Fatalf("data_dir %q accepted", dataDir)
		}
	}
	for _, join := range []string{
		"certs/node.key", "certs/node.crt", "backups/join",
		"bin/join", "logs/node.log", "node.json", ".",
		"data", "data/panels",
	} {
		_, err := LoadInstanceConfig(writeInstanceConfig(t,
			round16Fields(map[string]any{
				"mode": "gateway",
				"panels": []map[string]any{{
					"name":           "alpha",
					"panel_url":      "https://panel-a.example.com",
					"data_dir":       "data/panels/alpha",
					"join_code_file": join,
				}},
			})))
		if err == nil {
			t.Fatalf("join_code_file %q accepted", join)
		}
	}
	for _, panelDir := range []string{
		"certs", "backups", "bin", "data/panels", "logs/x",
	} {
		_, err := LoadInstanceConfig(writeInstanceConfig(t,
			round16Fields(map[string]any{
				"mode": "gateway",
				"panels": []map[string]any{{
					"name":      "alpha",
					"panel_url": "https://panel-a.example.com",
					"data_dir":  panelDir,
				}},
			})))
		if err == nil {
			t.Fatalf("panel data_dir %q accepted", panelDir)
		}
	}
	// Canonical and custom-contained shapes still load.
	cfg, err := LoadInstanceConfig(writeInstanceConfig(t,
		round16Fields(map[string]any{
			"mode":     "gateway",
			"data_dir": "tenants/top",
			"panels": []map[string]any{{
				"name":           "alpha",
				"panel_url":      "https://panel-a.example.com",
				"data_dir":       "tenants/alpha",
				"join_code_file": "tenants/alpha/join-code",
			}},
		})))
	if err != nil {
		t.Fatalf("custom contained paths rejected: %v", err)
	}
	if !strings.HasSuffix(cfg.Panels[0].DataDir,
		filepath.Join("tenants", "alpha")) {
		t.Fatalf("panel data dir = %q", cfg.Panels[0].DataDir)
	}
}

func TestRound16CustomLogCredentialTLSContainment(t *testing.T) {
	for name, extra := range map[string]map[string]any{
		"log outside":        {"log_file": "/etc/passwd"},
		"log in bin":         {"log_file": "bin/node.log"},
		"log over cred":      {"log_file": "data/node-credential.json"},
		"cred outside":       {"credential_file": "/tmp/cred.json"},
		"cred in backups":    {"credential_file": "backups/cred.json"},
		"cred over status":   {"credential_file": "data/status.json"},
		"log equals cred":    {"log_file": "data/x", "credential_file": "data/x"},
		"tls cert outside":   {"tls": map[string]any{"cert_file": "/etc/ssl/cert.pem", "key_file": "certs/node.key"}},
		"tls key in backups": {"tls": map[string]any{"cert_file": "certs/node.crt", "key_file": "backups/node.key"}},
	} {
		if _, err := LoadInstanceConfig(writeInstanceConfig(t,
			round16Fields(extra))); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// Canonical log/credential homes still load.
	if _, err := LoadInstanceConfig(writeInstanceConfig(t,
		round16Fields(map[string]any{
			"log_file":        "logs/node.log",
			"credential_file": "data/node-credential.json",
		}))); err != nil {
		t.Fatalf("canonical log/credential rejected: %v", err)
	}
}

func round16Pair(t *testing.T, notBefore, notAfter time.Time) ([]byte, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(16),
		Subject:      pkix.Name{CommonName: "dns.example.com"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		DNSNames:     []string{"dns.example.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl,
		&key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func TestRound16TLSCertExpiryChecked(t *testing.T) {
	write := func(t *testing.T, certPEM, keyPEM []byte) string {
		t.Helper()
		path := writeInstanceConfig(t, round16Fields(map[string]any{
			"tls": map[string]any{
				"cert_file": "certs/node.crt",
				"key_file":  "certs/node.key",
			},
		}))
		dir := filepath.Dir(path)
		if err := os.MkdirAll(filepath.Join(dir, "certs"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "certs", "node.crt"),
			certPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "certs", "node.key"),
			keyPEM, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	// Round 31: an expired/not-yet-valid manual pair defers
	// DoT/DoH with the reason recorded; it must NOT fail
	// config load (that killed plain DNS and every panel
	// repair path that loads the config).
	expiredCert, expiredKey := round16Pair(t,
		time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	cfg, err := LoadInstanceConfig(write(t, expiredCert, expiredKey))
	if err != nil || !strings.Contains(cfg.TLSCertError, "expired") {
		t.Fatalf("expired TLS cert: cfg=%+v err=%v, want load ok + deferred reason", cfg, err)
	}
	futureCert, futureKey := round16Pair(t,
		time.Now().Add(24*time.Hour), time.Now().Add(48*time.Hour))
	cfg, err = LoadInstanceConfig(write(t, futureCert, futureKey))
	if err != nil || !strings.Contains(cfg.TLSCertError, "not valid before") {
		t.Fatalf("future TLS cert: cfg=%+v err=%v, want load ok + deferred reason", cfg, err)
	}
	goodCert, goodKey := round16Pair(t,
		time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour))
	if _, err := LoadInstanceConfig(write(t, goodCert, goodKey)); err != nil {
		t.Fatalf("valid TLS pair rejected: %v", err)
	}
}

func TestRound16CorruptStagedMetaParked(t *testing.T) {
	cfg := labConfig(t, nil)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	applier := &stagedUpdateApplier{
		cfg: cfg, unit: "rmd-node-node1.service",
		binaryPath: filepath.Join(cfg.DataDir, "rmd-node"),
		run: func(ctx context.Context, name string, args ...string) error {
			return nil
		},
		healthWait: time.Second, sleep: func(time.Duration) {},
		now: time.Now,
	}
	for name, meta := range map[string]string{
		"corrupt":    "{not json",
		"incomplete": `{"version":"banana","sha256":"zz"}`,
		"future":     `{"version":"v9.9.9","sha256":"` + strings.Repeat("a", 64) + `","staged_at":9999999999}`,
	} {
		if err := os.WriteFile(cfg.stagedUpdateMeta(),
			[]byte(meta), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := applier.apply(context.Background()); err == nil {
			t.Fatalf("%s meta applied without error", name)
		}
		if _, err := os.Stat(cfg.stagedUpdateMeta()); !os.IsNotExist(err) {
			t.Fatalf("%s meta left live for the watcher loop", name)
		}
		if _, err := os.Stat(cfg.stagedUpdateMeta() + ".failed"); err != nil {
			t.Fatalf("%s meta not parked: %v", name, err)
		}
		_ = os.Remove(cfg.stagedUpdateMeta() + ".failed")
	}
}

func TestRound16BoundedStateReads(t *testing.T) {
	dir := t.TempDir()
	big := filepath.Join(dir, "big")
	if err := os.WriteFile(big,
		[]byte(strings.Repeat("x", 8192)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readStateFileBounded(big, 4096); err == nil {
		t.Fatal("oversize join-code-sized file read unbounded")
	}
	// Credential/identity JSON caps reject oversize state.
	cfg := labConfig(t, nil)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	credPath := filepath.Join(cfg.DataDir, "node-credential.json")
	if err := os.WriteFile(credPath,
		[]byte(strings.Repeat(" ", 128<<10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCredential(credPath); err == nil {
		t.Fatal("oversize credential accepted")
	}
	// Identity key oversize is an error, not a silent regenerate.
	if err := os.WriteFile(filepath.Join(cfg.DataDir, "node-key.pem"),
		[]byte(strings.Repeat("x", 128<<10)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateNodeIdentity(cfg, "node-1"); err == nil {
		t.Fatal("oversize node key accepted/regenerated")
	}
}

func TestRound16AppliedAtZeroGraceDeadline(t *testing.T) {
	cfg := labConfig(t, nil)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ac := &appliedConfig{
		ConfigVersion: 3, Enabled: true,
		Config: gatewayConfigV1(), AppliedAt: 0,
	}
	ac.Config.ConfigVersion = 3
	if err := storeAppliedConfig(cfg, ac); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-100 * time.Hour)
	if err := os.Chtimes(cfg.appliedConfigPath(), old, old); err != nil {
		t.Fatal(err)
	}
	loaded, err := loadAppliedConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AppliedAt != old.Unix() {
		t.Fatalf("applied_at=0 aged to %d, want mtime %d",
			loaded.AppliedAt, old.Unix())
	}
	if loaded.AppliedAt+offlineGraceSeconds > time.Now().Unix() {
		t.Fatal("100h-old cache still inside grace")
	}
	// A future mtime cannot stretch grace past now+72h.
	future := time.Now().Add(1000 * time.Hour)
	if err := os.Chtimes(cfg.appliedConfigPath(), future, future); err != nil {
		t.Fatal(err)
	}
	loaded, err = loadAppliedConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AppliedAt > time.Now().Unix() {
		t.Fatalf("future mtime stretched applied_at to %d", loaded.AppliedAt)
	}
}

func TestRound16ACMEStatePersistsAcrossRestart(t *testing.T) {
	cfg := labConfig(t, nil)
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	var issues atomic.Int64
	newACMEAgent := func() *Agent {
		agent := newAgent(cfg, &centralClient{baseURL: "http://127.0.0.1:1"})
		agent.acmeIssue = func(domain, email string) ([]byte, []byte, error) {
			issues.Add(1)
			certPEM, keyPEM := testPair1038For(t, domain)
			return certPEM, keyPEM, nil
		}
		return agent
	}
	waitIssued := func(agent *Agent) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			agent.mu.Lock()
			status := agent.acmeStatus
			agent.mu.Unlock()
			if strings.HasPrefix(status, "issued:") {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("ACME issuance did not finish")
	}
	first := newACMEAgent()
	first.mu.Lock()
	first.applyTransportsLocked(&RemoteTransports{
		ACMEDomain: "dns.example.com", ACMESeq: 7})
	first.mu.Unlock()
	waitIssued(first)
	if got := issues.Load(); got != 1 {
		t.Fatalf("issues = %d, want 1", got)
	}
	// Restart: same seq + same domain must NOT re-issue.
	second := newACMEAgent()
	second.mu.Lock()
	second.applyTransportsLocked(&RemoteTransports{
		ACMEDomain: "dns.example.com", ACMESeq: 7})
	second.mu.Unlock()
	time.Sleep(150 * time.Millisecond)
	if got := issues.Load(); got != 1 {
		t.Fatalf("restart re-issued same seq: issues = %d", got)
	}
	// Domain change without a seq bump must issue for the new
	// domain (the stored cert covers only dns.example.com).
	second.mu.Lock()
	second.applyTransportsLocked(&RemoteTransports{
		ACMEDomain: "other.example.com", ACMESeq: 7})
	second.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for issues.Load() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := issues.Load(); got != 2 {
		t.Fatalf("domain change without seq did not issue: issues = %d", got)
	}
	// Wait for the async issuance to finish persisting before
	// TempDir cleanup, or RemoveAll races the writer.
	waitIssued(second)
	second.acmeMu.Lock()
	second.acmeMu.Unlock()
}

func TestRound16ConfigApplyFailureStillStagesUpdate(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1",
		"credential": "gw-credential",
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	central.joinResp["config"] = gatewayConfigV1()
	if err := agent.joinIfNeeded(context.Background(), "join-code-xyz"); err != nil {
		t.Fatal(err)
	}
	invalid := gatewayConfigV1()
	invalid.ConfigVersion = 3
	invalid.Tenants = append(invalid.Tenants, invalid.Tenants[0])
	rawInvalid, err := json.Marshal(invalid)
	if err != nil {
		t.Fatal(err)
	}
	var invalidMap map[string]any
	if err := json.Unmarshal(rawInvalid, &invalidMap); err != nil {
		t.Fatal(err)
	}
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{
		"status": "ok", "enabled": true,
		"config": invalidMap,
		"update": map[string]any{
			"version": "v9.9.9",
			"url": "https://github.com/RMDxRambod/RMD-Panel/" +
				"releases/download/v9.9.9/rmd-panel-linux-amd64",
			"sha256": strings.Repeat("b", 64),
		},
	})
	central.mu.Unlock()
	err = agent.heartbeatOnce(context.Background())
	if err == nil {
		t.Fatal("invalid config heartbeat returned no error")
	}
	agent.mu.Lock()
	key, status := agent.updateKey, agent.updateStatus
	agent.mu.Unlock()
	if key == "" || !strings.Contains(status, "v9.9.9") {
		t.Fatalf("corrective update swallowed by apply failure: "+
			"key=%q status=%q", key, status)
	}
}
