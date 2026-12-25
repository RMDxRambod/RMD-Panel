package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"whiteprivatedns/internal/core/upstream"
)

func round10Tenant(t *testing.T) (*tenantRuntime, *upstream.UpstreamPool, RemoteTenant) {
	t.Helper()
	cfg := labConfig(t, nil)
	shared := upstream.NewUpstreamPool(
		[]string{"9.9.9.9:53"}, time.Second, true, "")
	remote := RemoteTenant{
		TenantID: "t1", AllowedPlans: []string{"gaming"},
		Clients: []RemoteClient{{
			ID: "c1", AllowedIPs: []string{"203.0.113.1"},
			ProfilePlan: "gaming", Enabled: boolPtr(true),
		}},
	}
	tn, err := newTenantRuntime(cfg, shared, remote)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tn.close)
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	return tn, shared, remote
}

// Bug 17: re-applying with the same pool must keep the SAME
// handler (and matcher), or every config push resets the
// rate limiter / in-flight count / coalescing / negative cache.
func TestRound10HandlerReusedAcrossApply(t *testing.T) {
	tn, shared, remote := round10Tenant(t)
	handlerBefore := tn.currentHandler()
	matcherBefore := tn.currentMatcher()
	remote.Clients = append(remote.Clients, RemoteClient{
		ID: "c2", AllowedIPs: []string{"203.0.113.2"},
		ProfilePlan: "gaming", Enabled: boolPtr(true),
	})
	if err := tn.applyRemote(shared, remote); err != nil {
		t.Fatal(err)
	}
	if tn.currentHandler() != handlerBefore {
		t.Fatal("handler recreated on same-pool apply: pressure caps reset")
	}
	if tn.currentMatcher() != matcherBefore {
		t.Fatal("matcher recreated on same-pool apply")
	}
	// New client is live after publish.
	if tn.clients.Count() != 2 {
		t.Fatal("new client not in index after apply")
	}
}

// Bug 16: while a publish is blocked, queries keep seeing the
// previous snapshot whole: the new client and allow_all flip
// must not be visible before the atomic publish.
func TestRound10PublishIsAtomic(t *testing.T) {
	tn, shared, remote := round10Tenant(t)
	remote.AllowAll = true
	remote.Clients = append(remote.Clients, RemoteClient{
		ID: "c2", AllowedIPs: []string{"203.0.113.2"},
		ProfilePlan: "gaming", Enabled: boolPtr(true),
	})
	tn.publishMu.Lock()
	done := make(chan error, 1)
	go func() { done <- tn.applyRemote(shared, remote) }()
	// Staging (DB commit) may proceed; publish must wait.
	time.Sleep(150 * time.Millisecond)
	select {
	case err := <-done:
		tn.publishMu.Unlock()
		t.Fatalf("apply finished while publish lock held: %v", err)
	default:
	}
	if tn.clients.Count() != 1 {
		tn.publishMu.Unlock()
		t.Fatal("new client visible before publish (half-applied snapshot)")
	}
	if tn.clients.IsAllowAll() {
		tn.publishMu.Unlock()
		t.Fatal("allow_all flipped before publish (half-applied snapshot)")
	}
	tn.publishMu.Unlock()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if tn.clients.Count() != 2 {
		t.Fatal("new client missing after publish")
	}
	if !tn.clients.IsAllowAll() {
		t.Fatal("allow_all not flipped after publish")
	}
}

// Bug 8: an ancestor symlink (e.g. /opt -> /data/opt) must not
// break instance containment; a planted inner symlink escaping
// the instance still must.
func TestRound10ContainmentWithAncestorSymlink(t *testing.T) {
	root := t.TempDir()
	realOpt := filepath.Join(root, "data-opt")
	inst := filepath.Join(realOpt, "rmd-node-x")
	if err := os.MkdirAll(filepath.Join(inst, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	linkOpt := filepath.Join(root, "opt")
	if err := os.Symlink(realOpt, linkOpt); err != nil {
		t.Skipf("symlink: %v", err)
	}
	cfgPath := filepath.Join(linkOpt, "rmd-node-x", "node.json")
	cfgJSON, _ := json.Marshal(map[string]any{
		"name": "x", "panel_url": "https://panel.example.com",
		"data_dir": filepath.Join(linkOpt, "rmd-node-x", "data"),
	})
	if err := os.WriteFile(cfgPath, cfgJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInstanceConfig(cfgPath); err != nil {
		t.Fatalf("ancestor symlink broke containment: %v", err)
	}
	// Planted inner symlink to outside: rejected.
	outside := filepath.Join(root, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(inst, "escape")); err != nil {
		t.Fatal(err)
	}
	cfgJSON, _ = json.Marshal(map[string]any{
		"name": "x", "panel_url": "https://panel.example.com",
		"data_dir": filepath.Join(linkOpt, "rmd-node-x", "escape", "data"),
	})
	if err := os.WriteFile(cfgPath, cfgJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInstanceConfig(cfgPath); err == nil {
		t.Fatal("inner symlink escaping instance accepted")
	}
}

// Bug 12: join_code_file is checked against EVERY panel's
// data_dir (not only earlier panels) and may not name a
// sensitive instance file (it is deleted after use).
func TestRound10JoinCodeFileChecks(t *testing.T) {
	write := func(t *testing.T, panels []map[string]any) error {
		dir := t.TempDir()
		cfgJSON, _ := json.Marshal(map[string]any{
			"name": "x", "panels": panels,
		})
		path := filepath.Join(dir, "node.json")
		if err := os.WriteFile(path, cfgJSON, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadInstanceConfig(path)
		return err
	}
	panel := func(name, dataDir, join string) map[string]any {
		return map[string]any{
			"name": name, "panel_url": "https://panel.example.com",
			"data_dir": dataDir, "join_code_file": join,
		}
	}
	// Join file inside the SECOND panel's data_dir, declared on
	// the first: order must not matter.
	err := write(t, []map[string]any{
		panel("a", "panels/a", "panels/b/join-code"),
		panel("b", "panels/b", "panels/b.join"),
	})
	if err == nil || !strings.Contains(err.Error(), "join_code_file") {
		t.Fatalf("join file in later panel data_dir: err=%v", err)
	}
	// Sensitive names are refused wherever they sit.
	for _, join := range []string{
		"panels/a/node-credential.json",
		"data/update-staged.json",
		"bin/rmd-node",
		"node.json",
	} {
		err := write(t, []map[string]any{
			panel("a", "panels/a", join),
		})
		if err == nil {
			t.Fatalf("sensitive join_code_file %q accepted", join)
		}
	}
	// A dedicated join file inside its own data_dir is fine.
	if err := write(t, []map[string]any{
		panel("a", "panels/a", "panels/a/join-code"),
	}); err != nil {
		t.Fatalf("dedicated join file refused: %v", err)
	}
}

// Bug 10: rename succeeds, reopen fails -> the log must come
// back after the retry instant, not stay dead until restart.
func TestRound10LogWriterReopensAfterFailure(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w := &rotatingWriter{path: path, file: f, maxBytes: 100}
	// Simulate the failed-reopen state: no handle, retry due.
	_ = f.Close()
	w.file = nil
	w.retryAt = time.Now().Add(-time.Second)
	if _, err := w.Write([]byte("alive again\n")); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "alive again") {
		t.Fatalf("log did not reopen after failure: %q", data)
	}
	_ = w.Close()
}

func round10ELF(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > 8<<20 {
		data = data[:8<<20] // header + body; checksum is ours
	}
	return data
}

// Bug 19: transient 5xx retried with backoff, partial resumed
// via Range, checksum mismatch drops the partial, low disk
// refused before writing.
func TestRound10DownloadRetryResumeDisk(t *testing.T) {
	oldBase := updateRetryBase
	updateRetryBase = time.Millisecond
	defer func() { updateRetryBase = oldBase }()

	payload := round10ELF(t)
	sum := sha256.Sum256(payload)
	want := hex.EncodeToString(sum[:])

	var calls atomic.Int32
	var sawRange atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			n := calls.Add(1)
			if n == 1 {
				http.Error(w, "boom", http.StatusBadGateway)
				return
			}
			if rng := r.Header.Get("Range"); rng != "" {
				sawRange.Store(rng)
				var have int64
				if _, err := fmt.Sscanf(rng, "bytes=%d-", &have); err == nil &&
					have > 0 && have < int64(len(payload)) {
					w.Header().Set("Content-Range", fmt.Sprintf(
						"bytes %d-%d/%d", have, len(payload)-1, len(payload)))
					w.WriteHeader(http.StatusPartialContent)
					_, _ = w.Write(payload[have:])
					return
				}
			}
			_, _ = w.Write(payload)
		}))
	defer srv.Close()

	agent := &Agent{cfg: &InstanceConfig{DataDir: t.TempDir()}}
	// Seed a partial: resume must continue from it.
	partial := filepath.Join(agent.cfg.DataDir,
		"rmd-node.update.part-"+want[:16])
	if err := os.WriteFile(partial, payload[:1000], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := agent.downloadUpdateBinary(context.Background(),
		srv.Client(), srv.URL, want); err != nil {
		t.Fatal(err)
	}
	if calls.Load() < 2 {
		t.Fatalf("5xx not retried: %d calls", calls.Load())
	}
	if rng, _ := sawRange.Load().(string); rng != "bytes=1000-" {
		t.Fatalf("resume Range = %q, want bytes=1000-", rng)
	}
	staged, err := os.ReadFile(filepath.Join(agent.cfg.DataDir, "rmd-node.update"))
	if err != nil {
		t.Fatal(err)
	}
	if sha256.Sum256(staged) != sum {
		t.Fatal("staged binary checksum mismatch after resume")
	}

	// Low disk: refused before any request/write.
	oldFree := freeDiskBytesFn
	freeDiskBytesFn = func(string) int64 { return 1024 }
	defer func() { freeDiskBytesFn = oldFree }()
	agent2 := &Agent{cfg: &InstanceConfig{DataDir: t.TempDir()}}
	err = agent2.downloadUpdateBinary(context.Background(),
		srv.Client(), srv.URL, want)
	if err == nil || !strings.Contains(err.Error(), "disk") {
		t.Fatalf("low disk not refused: %v", err)
	}
	entries, _ := os.ReadDir(agent2.cfg.DataDir)
	if len(entries) != 0 {
		t.Fatalf("low-disk download wrote files: %v", entries)
	}
}

// Bug 18: one panel's apply staging must not hold agent.mu:
// other panels' heartbeat handling (which takes agent.mu for
// short sections) proceeds while this snapshot stages.
func TestRound10ApplyDoesNotHoldAgentMu(t *testing.T) {
	tn, _, remote := round10Tenant(t)
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, nil)
	conn := agent.primary()
	conn.cred = &Credential{NodeID: "n1", Approved: true}
	tn.conn = conn
	agent.tenants[conn.tenantKey(remote.ID())] = tn
	agent.pool = tn.currentPool()

	remote.Clients = append(remote.Clients, RemoteClient{
		ID: "c2", AllowedIPs: []string{"203.0.113.2"},
		ProfilePlan: "gaming", Enabled: boolPtr(true),
	})
	rc := &RemoteConfig{
		ConfigVersion: 2, Enabled: boolPtr(false),
		Tenants: []RemoteTenant{remote},
	}
	// Block the apply at its publish step; staging is the long
	// part that used to run under agent.mu.
	tn.publishMu.Lock()
	done := make(chan error, 1)
	go func() { done <- agent.applyRemoteConfigFor(conn, rc, false) }()
	time.Sleep(200 * time.Millisecond)
	if !agent.mu.TryLock() {
		tn.publishMu.Unlock()
		t.Fatal("agent.mu held across apply staging: other panels blocked")
	}
	agent.mu.Unlock()
	tn.publishMu.Unlock()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("apply did not finish after publish unblocked")
	}
}
