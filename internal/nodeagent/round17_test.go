//go:build !windows

package nodeagent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Round 17 regressions: installer/node/update/backup audit.
// 1 rotate abort+restore lockout, 2 claim/finish fsync,
// 3 bad-request parking, 4 timeout accounting + process-group
// kill, 5 per-connection result slot, 6 unclaimed-vs-manual-op,
// 7 shared-gateway cooldown, 8 installer checksum verify.

func rotate17Cfg(t *testing.T, panel *fakeRotatePanel) (*InstanceConfig, string) {
	t.Helper()
	srv := httptest.NewServer(panel.handler())
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	cfg := &InstanceConfig{
		Name: "node1", Mode: ModeGateway, DataDir: dir, InstanceID: "inst",
		Panels: []PanelConnectionConfig{rotateTestConn(t, dir, "alpha", srv.URL, "old-token-a", true)},
	}
	return cfg, dir
}

// 1a: commit refused, abort succeeds, and storing the old token
// back would fail (full disk): the pre-written backup rename
// restores it, nothing rotated, plain error — no lockout, no
// exit-3 lie.
func TestRound17RotateAbortRestoreViaBackupRename(t *testing.T) {
	panel := &fakeRotatePanel{oldCred: "old-token-a", newCred: "new-token-a", commitMode: "refuse"}
	cfg, dir := rotate17Cfg(t, panel)
	oldStore := rotateStoreCredential
	rotateStoreCredential = func(path string, cred *Credential) error {
		if cred.Credential == "old-token-a" && !strings.HasSuffix(path, ".rotate-prev") {
			return errors.New("no space left on device")
		}
		return oldStore(path, cred)
	}
	t.Cleanup(func() { rotateStoreCredential = oldStore })

	_, err := RotateCredentials(context.Background(), cfg, &strings.Builder{})
	if err == nil || errors.Is(err, ErrRotationCommittedUnverified) ||
		errors.Is(err, ErrRotationRestoreFailed) {
		t.Fatalf("want plain rollback error, got %v", err)
	}
	if !panel.aborted || panel.committed {
		t.Fatalf("panel state: aborted=%v committed=%v", panel.aborted, panel.committed)
	}
	if got := readCred(t, dir, "alpha").Credential; got != "old-token-a" {
		t.Fatalf("old credential not restored via backup rename: %s", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "panels", "alpha", "node-credential.json.rotate-prev")); !os.IsNotExist(err) {
		t.Fatal("rotate backup left behind")
	}
}

// 1b: abort succeeds but BOTH restore paths fail: the file holds
// the dead new token. That is ErrRotationRestoreFailed (exit 1,
// installer snapshot recovery), never ErrRotationCommittedUnverified
// (exit 3, "file on disk is valid"), and the backup stays for
// recovery.
func TestRound17RotateAbortRestoreFailedIsNotExit3(t *testing.T) {
	panel := &fakeRotatePanel{oldCred: "old-token-a", newCred: "new-token-a", commitMode: "refuse"}
	cfg, dir := rotate17Cfg(t, panel)
	oldStore, oldRename := rotateStoreCredential, rotateRenameFile
	rotateStoreCredential = func(path string, cred *Credential) error {
		if cred.Credential == "old-token-a" && !strings.HasSuffix(path, ".rotate-prev") {
			return errors.New("no space left on device")
		}
		return oldStore(path, cred)
	}
	rotateRenameFile = func(oldpath, newpath string) error {
		return errors.New("read-only file system")
	}
	t.Cleanup(func() { rotateStoreCredential, rotateRenameFile = oldStore, oldRename })

	_, err := RotateCredentials(context.Background(), cfg, &strings.Builder{})
	if !errors.Is(err, ErrRotationRestoreFailed) {
		t.Fatalf("want ErrRotationRestoreFailed, got %v", err)
	}
	if errors.Is(err, ErrRotationCommittedUnverified) {
		t.Fatalf("restore failure must not claim committed-unverified: %v", err)
	}
	if !strings.Contains(err.Error(), "باطل‌شده") {
		t.Fatalf("message must say the file holds the invalidated token: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "panels", "alpha", "node-credential.json.rotate-prev")); err != nil {
		t.Fatal("recovery backup must stay when restore fails")
	}
}

// 2a: claim durability failure: nothing executes, the claim is
// parked and an honest failed result is written.
func TestRound17ClaimSyncFailureExecutesNothing(t *testing.T) {
	fakeInstallerServer(t, http.StatusOK)
	ran := false
	runner := func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		ran = true
		return "", nil
	}
	a, cfg := reinstallApplierTest(t, runner)
	oldSync := reinstallSyncDir
	reinstallSyncDir = func(string) error { return errors.New("fsync failed") }
	t.Cleanup(func() { reinstallSyncDir = oldSync })
	now := time.Now().Unix()
	writeReinstallRequest(t, cfg, reinstallRequest{
		ID: "11111111-2222-4333-8444-171717171717", Connection: "cust-a",
		RequestedAt: now, ExpiresAt: now + 1800,
	})
	if err := a.apply(context.Background()); err == nil {
		t.Fatal("claim sync failure must return an error")
	}
	if ran {
		t.Fatal("installer executed without a durable claim")
	}
	if _, err := os.Lstat(cfg.reinstallProcessingPath()); !os.IsNotExist(err) {
		t.Fatal("processing file left for the path unit to loop on")
	}
	if _, err := os.Lstat(cfg.reinstallProcessingPath() + ".bad"); err != nil {
		t.Fatal("claim not parked")
	}
	if res := readReinstallResult(t, cfg); res.State != "failed" {
		t.Fatalf("result: %+v", res)
	}
}

// 2b: a resurrected .processing (power cut after the result was
// written) never overwrites the recorded success, and a
// resurrected request with a terminal result never re-runs.
func TestRound17ResurrectedClaimKeepsRecordedResult(t *testing.T) {
	fakeInstallerServer(t, http.StatusOK)
	ran := false
	runner := func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		ran = true
		return "", nil
	}
	now := time.Now().Unix()
	id := "11111111-2222-4333-8444-181818181818"
	for _, resurrect := range []string{"processing", "request"} {
		a, cfg := reinstallApplierTest(t, runner)
		ran = false
		req := reinstallRequest{ID: id, Connection: "cust-a", RequestedAt: now, ExpiresAt: now + 1800}
		raw, _ := json.Marshal(req)
		path := cfg.reinstallProcessingPath()
		if resurrect == "request" {
			path = cfg.reinstallRequestPath()
		}
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		resRaw, _ := json.Marshal(reinstallResult{
			ID: id, Connection: "cust-a", State: "succeeded",
			Message: "ok", UpdatedAt: now,
		})
		if err := os.WriteFile(cfg.reinstallResultPathFor("cust-a"), resRaw, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := a.apply(context.Background()); err == nil {
			t.Fatalf("%s: resurrected claim must return an error", resurrect)
		}
		if ran {
			t.Fatalf("%s: recorded reinstall re-executed", resurrect)
		}
		if res := readReinstallResult(t, cfg); res.State != "succeeded" {
			t.Fatalf("%s: recorded success overwritten: %+v", resurrect, res)
		}
		if _, err := os.Lstat(cfg.reinstallProcessingPath()); !os.IsNotExist(err) {
			t.Fatalf("%s: processing left behind", resurrect)
		}
	}
}

// 2c: claim and finish both fsync the data directory.
func TestRound17ClaimAndFinishSyncDir(t *testing.T) {
	fakeInstallerServer(t, http.StatusOK)
	runner := func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		return "ok", nil
	}
	a, cfg := reinstallApplierTest(t, runner)
	syncs := 0
	oldSync := reinstallSyncDir
	reinstallSyncDir = func(dir string) error { syncs++; return oldSync(dir) }
	t.Cleanup(func() { reinstallSyncDir = oldSync })
	now := time.Now().Unix()
	writeReinstallRequest(t, cfg, reinstallRequest{
		ID: "11111111-2222-4333-8444-191919191919", RequestedAt: now, ExpiresAt: now + 1800,
	})
	if err := a.apply(context.Background()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if syncs < 2 {
		t.Fatalf("claim+finish dir syncs = %d, want >= 2", syncs)
	}
}

// 3: corrupt and symlink requests are parked (.bad) so the path
// unit goes quiet; a parseable id gets a terminal result.
func TestRound17BadRequestParkedWithResult(t *testing.T) {
	fakeInstallerServer(t, http.StatusOK)
	ran := false
	runner := func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		ran = true
		return "", nil
	}
	now := time.Now().Unix()

	a, cfg := reinstallApplierTest(t, runner)
	writeReinstallRequest(t, cfg, reinstallRequest{
		ID: "11111111-2222-4333-8444-202020202020", Connection: "../evil",
		RequestedAt: now, ExpiresAt: now + 1800,
	})
	if err := a.apply(context.Background()); err == nil {
		t.Fatal("corrupt request must return an error")
	}
	if ran {
		t.Fatal("corrupt request executed")
	}
	if _, err := os.Lstat(cfg.reinstallProcessingPath() + ".bad"); err != nil {
		t.Fatal("corrupt request not parked")
	}
	if res := readReinstallResult(t, cfg); res.State != "failed" ||
		res.ID != "11111111-2222-4333-8444-202020202020" {
		t.Fatalf("corrupt request result: %+v", res)
	}

	a, cfg = reinstallApplierTest(t, runner)
	if err := os.Symlink("/etc/passwd", cfg.reinstallRequestPath()); err != nil {
		t.Fatal(err)
	}
	if err := a.apply(context.Background()); err == nil {
		t.Fatal("symlink request must return an error")
	}
	if _, err := os.Lstat(cfg.reinstallRequestPath()); !os.IsNotExist(err) {
		t.Fatal("symlink request left for the path unit to loop on")
	}
	if info, err := os.Lstat(cfg.reinstallProcessingPath() + ".bad"); err != nil ||
		info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink not parked as-is: %v %v", info, err)
	}
}

// 4a: timeout accounting sums inside the unit and agent budgets.
func TestRound17TimeoutAccounting(t *testing.T) {
	total := reinstallHelperFlockWait + reinstallDownloadTimeout +
		reinstallRunTimeout + 15*time.Second // staged-update queue
	if total >= reinstallUnitTimeout {
		t.Fatalf("flock+download+run+queue %v must fit unit %v", total, reinstallUnitTimeout)
	}
	if reinstallHelperFlockWait+reinstallDownloadTimeout+reinstallRunTimeout >= reinstallRunningTimeout {
		t.Fatal("agent running expiry must cover flock+download+run")
	}
}

// 4b: a timed-out installer dies with its process group and
// Wait does not hang on the grandchild's pipe.
func TestRound17RunnerKillsProcessGroup(t *testing.T) {
	dir := t.TempDir()
	pidFile := filepath.Join(dir, "grandchild.pid")
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := defaultReinstallRunner(ctx, os.Environ(), "/bin/bash", "-c",
		"sleep 30 & echo $! > "+pidFile+"; wait")
	if err == nil {
		t.Fatal("timed-out runner must return an error")
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("runner hung %v after timeout", elapsed)
	}
	raw, rerr := os.ReadFile(pidFile)
	if rerr != nil {
		t.Fatalf("grandchild pid file: %v", rerr)
	}
	pid, perr := strconv.Atoi(strings.TrimSpace(string(raw)))
	if perr != nil {
		t.Fatalf("grandchild pid: %v", perr)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := syscall.Kill(pid, 0); err != nil {
			return // grandchild is gone
		}
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("grandchild %d orphaned by timeout kill", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// 5: per-connection result slots never overwrite each other,
// and adoption leaves the other customer's result in place.
func TestRound17PerConnectionResultSlot(t *testing.T) {
	a, cfg := reinstallApplierTest(t, nil)
	reqA := &reinstallRequest{ID: "11111111-2222-4333-8444-212121212121", Connection: "cust-a"}
	reqB := &reinstallRequest{ID: "11111111-2222-4333-8444-222222222222", Connection: "cust-b"}
	if err := a.writeResult(reqA, "succeeded", "a ok"); err != nil {
		t.Fatal(err)
	}
	if err := a.writeResult(reqB, "failed", "b failed"); err != nil {
		t.Fatal(err)
	}
	for conn, want := range map[string]string{"cust-a": "succeeded", "cust-b": "failed"} {
		raw, err := os.ReadFile(cfg.reinstallResultPathFor(conn))
		if err != nil {
			t.Fatalf("result %s: %v", conn, err)
		}
		var res reinstallResult
		if json.Unmarshal(raw, &res) != nil || res.State != want || res.Connection != conn {
			t.Fatalf("result %s overwritten: %+v", conn, res)
		}
	}
	// Adoption by cust-a removes only cust-a's slot.
	agent, conn := reinstallTestAgent(t)
	agent.cfg, conn.cfg, conn.name = cfg, cfg, "cust-a"
	st := &reinstallState{ID: reqA.ID, State: "running", StartedAt: time.Now().Unix()}
	if status := agent.reinstallStatusFor(conn); status != nil {
		_ = status
	}
	adopted := agent.adoptReinstallResult(conn, st)
	if adopted == nil || adopted.State != "succeeded" {
		t.Fatalf("adopted: %+v", adopted)
	}
	if _, err := os.Lstat(cfg.reinstallResultPathFor("cust-b")); err != nil {
		t.Fatal("other customer's result removed by adoption")
	}
}

// 6: an unclaimed request queued behind a manual operation
// (instance lock held) is not misdiagnosed as an old helper.
func TestRound17UnclaimedQueuedBehindManualOp(t *testing.T) {
	a, conn := reinstallTestAgent(t)
	lockDir := t.TempDir()
	t.Setenv("RMD_NODE_LOCK_DIR", lockDir)
	lockPath := filepath.Join(lockDir, "rmd-node-node1.lock")
	holder, err := openInstanceLockFile(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := tryLockFile(holder); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	d := &ReinstallDirective{
		ID:          "11111111-2222-4333-8444-232323232323",
		RequestedAt: now, ExpiresAt: now + 7200,
	}
	a.handleReinstallDirective(context.Background(), conn, nil, d)
	st, _ := loadReinstallState(conn.cfg.reinstallStatePath())
	st.StartedAt = now - int64(reinstallUnclaimedTimeout.Seconds()) - 60
	if err := saveReinstallState(conn.cfg.reinstallStatePath(), st); err != nil {
		t.Fatal(err)
	}
	if status := a.reinstallStatusFor(conn); status == nil || status.State != "running" {
		t.Fatalf("queued behind manual op must stay running, got %+v", status)
	}
	if _, err := os.Lstat(a.cfg.reinstallRequestPath()); err != nil {
		t.Fatal("queued request deleted by unclaimed expiry")
	}
	// Lock released and still unclaimed: now it really is the
	// helper-missing case.
	unlockFile(holder)
	_ = holder.Close()
	if status := a.reinstallStatusFor(conn); status == nil || status.State != "failed" ||
		!strings.Contains(status.Message, "helper") {
		t.Fatalf("helper-missing after lock release: %+v", status)
	}
}

// 7: shared-gateway cooldown refuses another connection, allows
// the same connection's retry and dedicated nodes.
func TestRound17SharedGatewayCooldown(t *testing.T) {
	now := time.Now().Unix()
	setup := func(panels int, connName string) (*Agent, *panelConnection) {
		a, conn := reinstallTestAgent(t)
		conn.name = connName
		if panels > 1 {
			a.cfg.Panels = []PanelConnectionConfig{{Name: "cust-a"}, {Name: "cust-b"}}
		}
		cdRaw, _ := json.Marshal(reinstallCooldown{
			Connection: "cust-a", ID: "11111111-2222-4333-8444-242424242424",
			FinishedAt: now - 60,
		})
		if err := os.WriteFile(a.cfg.reinstallCooldownPath(), cdRaw, 0o644); err != nil {
			t.Fatal(err)
		}
		return a, conn
	}
	directive := func(id string) *ReinstallDirective {
		return &ReinstallDirective{ID: id, RequestedAt: now, ExpiresAt: now + 1800}
	}

	a, conn := setup(2, "cust-b")
	a.handleReinstallDirective(context.Background(), conn, nil,
		directive("11111111-2222-4333-8444-252525252525"))
	if status := a.reinstallStatusFor(conn); status == nil || status.State != "failed" ||
		!strings.Contains(status.Message, "سرور مشترک") {
		t.Fatalf("other customer during cooldown: %+v", status)
	}
	if _, err := os.Lstat(a.cfg.reinstallRequestPath()); !os.IsNotExist(err) {
		t.Fatal("cooled-down directive reached the helper")
	}

	a, conn = setup(2, "cust-a")
	a.handleReinstallDirective(context.Background(), conn, nil,
		directive("11111111-2222-4333-8444-262626262626"))
	if status := a.reinstallStatusFor(conn); status == nil || status.State != "running" {
		t.Fatalf("same connection retry must be allowed: %+v", status)
	}

	a, conn = setup(1, "cust-b")
	a.handleReinstallDirective(context.Background(), conn, nil,
		directive("11111111-2222-4333-8444-272727272727"))
	if status := a.reinstallStatusFor(conn); status == nil || status.State != "running" {
		t.Fatalf("dedicated node must not be cooled down: %+v", status)
	}
}

// 8: installer checksum mismatch / missing sums refuse to run.
func TestRound17InstallerChecksumVerified(t *testing.T) {
	installerBody := "#!/usr/bin/env bash\n# RMD NODE installer\ncmd_reinstall() { :; }\n"
	for _, tc := range []struct {
		name string
		sums string
		code int
	}{
		{"mismatch", strings.Repeat("0", 64) + "  install-rmd-node.sh\n", 200},
		{"missing entry", strings.Repeat("0", 64) + "  other.sh\n", 200},
		{"sums 404", "", 404},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasSuffix(r.URL.Path, "SHA256SUMS.txt") {
					if tc.code != 200 {
						w.WriteHeader(tc.code)
						return
					}
					fmt.Fprint(w, tc.sums)
					return
				}
				fmt.Fprint(w, installerBody)
			}))
			defer srv.Close()
			old := reinstallInstallerURL
			reinstallInstallerURL = srv.URL + "/install-rmd-node.sh"
			defer func() { reinstallInstallerURL = old }()
			ran := false
			runner := func(ctx context.Context, env []string, name string, args ...string) (string, error) {
				ran = true
				return "", nil
			}
			a, cfg := reinstallApplierTest(t, runner)
			now := time.Now().Unix()
			writeReinstallRequest(t, cfg, reinstallRequest{
				ID:          "11111111-2222-4333-8444-282828282828",
				RequestedAt: now, ExpiresAt: now + 1800,
			})
			if err := a.apply(context.Background()); err == nil {
				t.Fatal("unverified installer must fail")
			}
			if ran {
				t.Fatal("unverified installer executed")
			}
			if res := readReinstallResult(t, cfg); res.State != "failed" {
				t.Fatalf("result: %+v", res)
			}
		})
	}
}
