package nodeagent

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Round 9 bug 3: data_dir/join_code_file must stay inside the
// instance directory. Absolute outside paths, ../ escapes,
// symlink components and overlapping panel dirs are rejected
// at load time.
func TestRound9ConfigPathContainment(t *testing.T) {
	base := map[string]any{"bind_ip": "203.0.113.10"}
	load := func(t *testing.T, fields map[string]any) error {
		t.Helper()
		merged := map[string]any{}
		for k, v := range base {
			merged[k] = v
		}
		for k, v := range fields {
			merged[k] = v
		}
		_, err := LoadInstanceConfig(writeInstanceConfig(t, merged))
		return err
	}

	if err := load(t, map[string]any{"data_dir": "/etc/rmd-evil"}); err == nil ||
		!strings.Contains(err.Error(), "inside the instance") {
		t.Fatalf("absolute outside data_dir err = %v", err)
	}
	if err := load(t, map[string]any{"data_dir": "../outside"}); err == nil {
		t.Fatal("../ data_dir accepted")
	}
	if err := load(t, map[string]any{"data_dir": "data/../../outside"}); err == nil {
		t.Fatal("nested ../ data_dir accepted")
	}
	// Panel paths escaping, and overlap between panels.
	panel := func(dataDir, join string) []map[string]any {
		return []map[string]any{
			{"name": "alpha", "panel_url": "https://a.example.com",
				"data_dir": dataDir, "join_code_file": join},
			{"name": "beta", "panel_url": "https://b.example.com",
				"data_dir":       "data/panels/beta",
				"join_code_file": "data/panels/beta/join-code"},
		}
	}
	if err := load(t, map[string]any{
		"panels": panel("/opt/other-instance/data", "data/panels/alpha/join-code"),
	}); err == nil {
		t.Fatal("panel data_dir outside instance accepted")
	}
	if err := load(t, map[string]any{
		"panels": panel("data/panels/alpha", "/tmp/join-code"),
	}); err == nil {
		t.Fatal("panel join_code_file outside instance accepted")
	}
	if err := load(t, map[string]any{
		"panels": panel("data/panels/beta", "data/panels/alpha/join-code"),
	}); err == nil {
		t.Fatal("overlapping panel data_dir accepted")
	}
	if err := load(t, map[string]any{
		"panels": panel("data/panels/alpha", "data/panels/beta/join-code"),
	}); err == nil {
		t.Fatal("join_code_file inside another panel's data_dir accepted")
	}
	// Canonical inside paths still load.
	if err := load(t, map[string]any{
		"panels": panel("data/panels/alpha", "data/panels/alpha/join-code"),
	}); err != nil {
		t.Fatalf("canonical panel paths rejected: %v", err)
	}
}

func TestRound9ConfigSymlinkEscapeRejected(t *testing.T) {
	dir := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "node.json")
	cfg := `{"bind_ip":"203.0.113.10","data_dir":"escape/data"}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInstanceConfig(path); err == nil {
		t.Fatal("data_dir through planted symlink accepted")
	}
	// Final component symlink rejected too.
	if err := os.Symlink(outside, filepath.Join(dir, "data-link")); err != nil {
		t.Fatal(err)
	}
	cfg = `{"bind_ip":"203.0.113.10","data_dir":"data-link"}`
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadInstanceConfig(path); err == nil {
		t.Fatal("symlink data_dir accepted")
	}
}

// Round 9 bug 13 (node): the ACME account key is generated and
// durably stored before any registration; an existing key is
// reused verbatim and a symlink key file is refused.
func TestRound9ACMEAccountKeyPersistedBeforeRegistration(t *testing.T) {
	dir := t.TempDir()
	accountPath := filepath.Join(dir, "acme-account.key")
	key, err := ensureACMEAccountKey(accountPath)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(accountPath)
	if err != nil {
		t.Fatalf("key not persisted before registration: %v", err)
	}
	if string(stored) != string(key) {
		t.Fatal("persisted key differs from returned key")
	}
	if info, err := os.Stat(accountPath); err != nil ||
		info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode = %v, %v", info, err)
	}
	again, err := ensureACMEAccountKey(accountPath)
	if err != nil || string(again) != string(key) {
		t.Fatalf("existing key not reused: %v", err)
	}
	// Symlink refused, target untouched.
	target := filepath.Join(dir, "target.key")
	if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureACMEAccountKey(link); err == nil {
		t.Fatal("symlink account key accepted")
	}
	if raw, _ := os.ReadFile(target); string(raw) != "original" {
		t.Fatal("symlink target was overwritten")
	}
	// Unwritable destination: error, so issuance aborts instead
	// of registering an account with an unpersisted key.
	blocker := filepath.Join(dir, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ensureACMEAccountKey(
		filepath.Join(blocker, "acme-account.key")); err == nil {
		t.Fatal("persist failure not reported")
	}
}

// Round 9 load bug: applyRemote held the tenant write lock
// across FlushTraffic/ListClients/ReplaceClients, stalling
// route()/servable()/currentHandler() on the read lock. The
// query path now loads an atomic state; holding applyMu (the
// heavy apply) must not block it.
func TestRound9ApplyDoesNotBlockQueryPath(t *testing.T) {
	cfg := labConfig(t, nil)
	remote := RemoteTenant{TenantID: "t1"}
	tenant, err := newTenantRuntime(cfg, nil, remote)
	if err != nil {
		t.Fatal(err)
	}
	defer tenant.close()
	tenant.setEnabled(true)
	tenant.applyMu.Lock()
	done := make(chan bool, 1)
	go func() {
		_ = tenant.servable()
		_ = tenant.currentHandler()
		_ = tenant.currentMatcher()
		_ = tenant.remoteSnapshot()
		done <- true
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("query path blocked behind tenant apply lock")
	}
	tenant.applyMu.Unlock()
}

// Concurrent applies and query-path reads must be race-free
// and always observe a whole state.
func TestRound9ConcurrentApplyAndQueryPath(t *testing.T) {
	cfg := labConfig(t, nil)
	tenant, err := newTenantRuntime(cfg, nil, RemoteTenant{TenantID: "t1"})
	if err != nil {
		t.Fatal(err)
	}
	defer tenant.close()
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				_ = tenant.servable()
				_ = tenant.currentHandler()
				_ = tenant.status()
			}
		}()
	}
	for i := 0; i < 20; i++ {
		remote := RemoteTenant{
			TenantID: "t1", Name: "t1",
			AllowedPlans: []string{"gaming"},
		}
		if err := tenant.applyRemote(nil, remote); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()
	if !tenant.isEnabled() {
		t.Fatal("tenant not enabled after applies")
	}
}

// Round 9 load bug: usage ledger flush (write+fsync) ran under
// the ledger mutex on the relay path. A blocked flush must not
// block add() or snapshot().
func TestRound9UsageFlushOutsideMutex(t *testing.T) {
	dir := t.TempDir()
	ledger, err := loadTenantUsageLedger(filepath.Join(dir, "usage.json"))
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	ledger.writeFile = func(path string, data []byte) error {
		entered <- struct{}{}
		<-release
		return writeFileAtomic0600(path, data)
	}
	flushDone := make(chan struct{})
	go func() {
		ledger.add(2 << 20) // crosses the 1MiB flush threshold
		close(flushDone)
	}()
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("flush never started")
	}
	done := make(chan struct{})
	go func() {
		ledger.add(123)
		_ = ledger.snapshot()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("add/snapshot blocked behind ledger flush")
	}
	close(release)
	<-flushDone
	if got := ledger.snapshot().Total; got != (2<<20)+123 {
		t.Fatalf("total = %d", got)
	}
	ledger.flush()
	raw, err := os.ReadFile(filepath.Join(dir, "usage.json"))
	if err != nil || len(raw) == 0 {
		t.Fatalf("ledger not persisted: %v", err)
	}
}

// Round 9 load bug: log rotation rename failure grew the log
// unbounded, and closeLog closed the pre-rotation handle.
func TestRound9LogRotationRenameFailureCaps(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "node.log")
	// path.1 as a directory makes rename fail.
	if err := os.Mkdir(path+".1", 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	w := &rotatingWriter{path: path, file: f, maxBytes: 100}
	for i := 0; i < 50; i++ {
		if _, err := w.Write([]byte(strings.Repeat("x", 40) + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Size() > 200 {
		t.Fatalf("log grew unbounded on rename failure: %d bytes", info.Size())
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if w.file != nil {
		t.Fatal("writer handle not closed")
	}
	sizeBefore := info.Size()
	if _, err := w.Write([]byte("after close\n")); err != nil {
		t.Fatal(err)
	}
	info, _ = os.Stat(path)
	if info.Size() != sizeBefore {
		t.Fatal("write after close appended to log")
	}
}

func TestRound9CloseLogClosesPostRotationHandle(t *testing.T) {
	dir := t.TempDir()
	cfg := &InstanceConfig{LogFile: filepath.Join(dir, "node.log")}
	agent := &Agent{cfg: cfg}
	if err := agent.setupLog(); err != nil {
		t.Fatal(err)
	}
	agent.logWriter.maxBytes = 10
	for i := 0; i < 5; i++ {
		_, _ = agent.logWriter.Write([]byte("0123456789abcdef\n"))
	}
	if agent.logWriter.file == agent.logFile {
		t.Fatal("rotation did not replace handle; test is vacuous")
	}
	agent.closeLog()
	if agent.logWriter != nil {
		t.Fatal("logWriter not cleared")
	}
}
