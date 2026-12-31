package nodeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Panel-requested reinstall, node side: dedupe by id across
// restarts, running reported from persistent state, honest failed
// when the helper never claims the request, result adoption, and
// the root applier running the real installer shape with the
// token choice scoped to the requesting connection.

func reinstallTestAgent(t *testing.T) (*Agent, *panelConnection) {
	t.Helper()
	dir := t.TempDir()
	cfg := &InstanceConfig{Name: "node1", DataDir: dir}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: cfg, tenants: map[string]*tenantRuntime{}}
	conn := &panelConnection{agent: a, cfg: cfg, state: "serving"}
	a.connections = []*panelConnection{conn}
	return a, conn
}

func TestReinstallDirectiveDedupeAndResultAdoption(t *testing.T) {
	a, conn := reinstallTestAgent(t)
	now := time.Now().Unix()
	d := &ReinstallDirective{
		ID: "11111111-2222-4333-8444-555555555555", NewToken: true,
		RequestedAt: now, ExpiresAt: now + 1800,
	}
	a.handleReinstallDirective(context.Background(), conn, nil, d)
	st, err := loadReinstallState(conn.cfg.reinstallStatePath())
	if err != nil || st == nil || st.State != "running" || !st.NewToken {
		t.Fatalf("state after accept: %+v err=%v", st, err)
	}
	reqRaw, err := os.ReadFile(a.cfg.reinstallRequestPath())
	if err != nil {
		t.Fatalf("request file for helper: %v", err)
	}
	var req reinstallRequest
	if err := json.Unmarshal(reqRaw, &req); err != nil ||
		req.ID != d.ID || !req.NewToken || req.Connection != "" {
		t.Fatalf("request file: %+v err=%v", req, err)
	}
	if status := a.reinstallStatusFor(conn); status == nil ||
		status.ID != d.ID || status.State != "running" {
		t.Fatalf("reported status: %+v", status)
	}

	// Same id again (re-delivered directive, even after a
	// restart): never executed twice, request file untouched.
	before, _ := os.Stat(a.cfg.reinstallRequestPath())
	a2, conn2 := reinstallTestAgent(t)
	a2.cfg, conn2.cfg = a.cfg, conn.cfg
	a2.handleReinstallDirective(context.Background(), conn2, nil, d)
	after, _ := os.Stat(a.cfg.reinstallRequestPath())
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("duplicate directive rewrote the helper request")
	}
	// A different id while running: honest transient failed, the
	// running request keeps its state and report.
	other := &ReinstallDirective{
		ID:          "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
		RequestedAt: now, ExpiresAt: now + 1800,
	}
	a.handleReinstallDirective(context.Background(), conn, nil, other)
	if status := a.reinstallStatusFor(conn); status == nil ||
		status.ID != other.ID || status.State != "failed" {
		t.Fatalf("busy refusal status: %+v", status)
	}
	st, _ = loadReinstallState(conn.cfg.reinstallStatePath())
	if st.ID != d.ID || st.State != "running" {
		t.Fatalf("running state overwritten: %+v", st)
	}

	// Helper result lands: adopted, persisted, reported, removed.
	resRaw, _ := json.Marshal(reinstallResult{
		ID: d.ID, Connection: "", State: "succeeded",
		Message: "نصب مجدد نود با موفقیت تمام شد.", UpdatedAt: now + 60,
	})
	if err := os.WriteFile(a.cfg.reinstallResultPath(), resRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(a.cfg.reinstallRequestPath())
	if status := a.reinstallStatusFor(conn); status == nil ||
		status.State != "succeeded" {
		t.Fatalf("adopted status: %+v", status)
	}
	if _, err := os.Lstat(a.cfg.reinstallResultPath()); !os.IsNotExist(err) {
		t.Fatal("result file not removed after adoption")
	}
	// Terminal id re-delivered: still deduped, no new request.
	a.handleReinstallDirective(context.Background(), conn, nil, d)
	if _, err := os.Lstat(a.cfg.reinstallRequestPath()); !os.IsNotExist(err) {
		t.Fatal("terminal directive executed again")
	}
}

func TestReinstallDirectiveExpiredAndHelperMissing(t *testing.T) {
	a, conn := reinstallTestAgent(t)
	now := time.Now().Unix()
	expired := &ReinstallDirective{
		ID:          "11111111-2222-4333-8444-666666666666",
		RequestedAt: now - 3600, ExpiresAt: now - 60,
	}
	a.handleReinstallDirective(context.Background(), conn, nil, expired)
	if status := a.reinstallStatusFor(conn); status == nil ||
		status.State != "failed" || !strings.Contains(status.Message, "مهلت") {
		t.Fatalf("expired status: %+v", status)
	}
	if _, err := os.Lstat(a.cfg.reinstallRequestPath()); !os.IsNotExist(err) {
		t.Fatal("expired directive reached the helper")
	}

	// Accepted but the helper never claims it (old installer on
	// the server): honest failed after the unclaimed window, and
	// the stale request is dropped so it cannot run later.
	a, conn = reinstallTestAgent(t)
	d := &ReinstallDirective{
		ID:          "11111111-2222-4333-8444-777777777777",
		RequestedAt: now, ExpiresAt: now + 1800,
	}
	a.handleReinstallDirective(context.Background(), conn, nil, d)
	st, _ := loadReinstallState(conn.cfg.reinstallStatePath())
	st.StartedAt = now - int64(reinstallUnclaimedTimeout.Seconds()) - 60
	if err := saveReinstallState(conn.cfg.reinstallStatePath(), st); err != nil {
		t.Fatal(err)
	}
	status := a.reinstallStatusFor(conn)
	if status == nil || status.State != "failed" ||
		!strings.Contains(status.Message, "helper") {
		t.Fatalf("helper-missing status: %+v", status)
	}
	if _, err := os.Lstat(a.cfg.reinstallRequestPath()); !os.IsNotExist(err) {
		t.Fatal("stale unclaimed request not dropped")
	}
}

func reinstallApplierTest(t *testing.T, runner reinstallRunner) (*reinstallApplier, *InstanceConfig) {
	t.Helper()
	t.Setenv("RMD_NODE_LOCK_HELD", "1")
	dir := t.TempDir()
	etc := t.TempDir()
	cfg := &InstanceConfig{Name: "test1", DataDir: dir}
	a := &reinstallApplier{
		cfg: cfg, unit: "rmd-node-test1.service", etcDir: etc,
		run: runner, now: time.Now, timeout: time.Minute,
	}
	return a, cfg
}

func writeReinstallRequest(t *testing.T, cfg *InstanceConfig, req reinstallRequest) {
	t.Helper()
	raw, _ := json.Marshal(req)
	if err := os.WriteFile(cfg.reinstallRequestPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func readReinstallResult(t *testing.T, cfg *InstanceConfig) reinstallResult {
	t.Helper()
	raw, err := os.ReadFile(cfg.reinstallResultPath())
	if err != nil {
		// Per-connection result slot (round 17).
		matches, _ := filepath.Glob(filepath.Join(cfg.DataDir, "reinstall-result-*.json"))
		if len(matches) == 1 {
			raw, err = os.ReadFile(matches[0])
		}
	}
	if err != nil {
		t.Fatalf("result file: %v", err)
	}
	var res reinstallResult
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	return res
}

func fakeInstallerServer(t *testing.T, code int) *httptest.Server {
	t.Helper()
	// INSTALLER_VERSION far in the future: the round-71
	// anti-downgrade check must pass for the fake installer
	// whatever the running test binary's version is.
	installerBody := "#!/usr/bin/env bash\n# RMD NODE installer\nINSTALLER_VERSION=\"999.0.0\"\ncmd_reinstall() { :; }\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		if strings.HasSuffix(r.URL.Path, "SHA256SUMS.txt") {
			sum := sha256.Sum256([]byte(installerBody))
			fmt.Fprintf(w, "%s  install-rmd-node.sh\n", hex.EncodeToString(sum[:]))
			return
		}
		fmt.Fprint(w, installerBody)
	}))
	t.Cleanup(srv.Close)
	old := reinstallInstallerURL
	reinstallInstallerURL = srv.URL + "/install-rmd-node.sh"
	t.Cleanup(func() { reinstallInstallerURL = old })
	return srv
}

func TestApplyReinstallRequestRunsInstallerScopedToken(t *testing.T) {
	fakeInstallerServer(t, http.StatusOK)
	t.Setenv("RMD_NODE_JOIN_CODE", "must-not-leak")
	var gotArgs []string
	var gotEnv []string
	runner := func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		gotArgs = append([]string{name}, args...)
		gotEnv = env
		return "نصب مجدد تمام شد", nil
	}
	a, cfg := reinstallApplierTest(t, runner)
	now := time.Now().Unix()
	writeReinstallRequest(t, cfg, reinstallRequest{
		ID: "11111111-2222-4333-8444-888888888888", NewToken: true,
		Connection: "cust-a", RequestedAt: now, ExpiresAt: now + 1800,
	})
	if err := a.apply(context.Background()); err != nil {
		t.Fatalf("apply: %v", err)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{
		"/bin/bash", "reinstall --instance --name test1 --yes",
		"--new-token --new-token-panel cust-a",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("installer args %q missing %q", joined, want)
		}
	}
	envJoined := strings.Join(gotEnv, "\n")
	if strings.Contains(envJoined, "must-not-leak") ||
		!strings.Contains(envJoined, "RMD_NODE_INSTALLER_LOCK_HELD=1") ||
		!strings.Contains(envJoined, "RMD_NODE_SKIP_UPDATE_WATCHER_START=1") {
		t.Fatalf("installer env wrong: %s", envJoined)
	}
	res := readReinstallResult(t, cfg)
	if res.State != "succeeded" || res.Connection != "cust-a" ||
		!strings.Contains(res.Message, "توکن جدید") {
		t.Fatalf("result: %+v", res)
	}
	if _, err := os.Lstat(cfg.reinstallProcessingPath()); !os.IsNotExist(err) {
		t.Fatal("processing file left behind")
	}
	// Installer temp removed from the etc dir.
	entries, _ := os.ReadDir(a.etcDir)
	if len(entries) != 0 {
		t.Fatalf("etc dir leftovers: %v", entries)
	}
}

func TestApplyReinstallRequestFailureOutcomes(t *testing.T) {
	fakeInstallerServer(t, http.StatusOK)
	now := time.Now().Unix()
	cases := []struct {
		name   string
		output string
		state  string
	}{
		{"rollback", "نصب مجدد ناموفق بود و نمونه به وضعیت قبلی برگشت", "rolled_back"},
		{"port conflict", "✕ تعارض پورت — نصب قبل از هر تغییری متوقف شد", "failed"},
		{"plain failure", "✕ خطا: دانلود ناموفق بود", "failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := func(ctx context.Context, env []string, name string, args ...string) (string, error) {
				return tc.output, errors.New("exit status 1")
			}
			a, cfg := reinstallApplierTest(t, runner)
			writeReinstallRequest(t, cfg, reinstallRequest{
				ID:          "11111111-2222-4333-8444-999999999999",
				RequestedAt: now, ExpiresAt: now + 1800,
			})
			if err := a.apply(context.Background()); err == nil {
				t.Fatal("failed installer must return an error")
			}
			if res := readReinstallResult(t, cfg); res.State != tc.state {
				t.Fatalf("result state %q, want %q (%+v)", res.State, tc.state, res)
			}
		})
	}

	// Installer download unavailable: honest failed, nothing ran.
	fakeInstallerServer(t, http.StatusInternalServerError)
	ran := false
	runner := func(ctx context.Context, env []string, name string, args ...string) (string, error) {
		ran = true
		return "", nil
	}
	a, cfg := reinstallApplierTest(t, runner)
	writeReinstallRequest(t, cfg, reinstallRequest{
		ID:          "11111111-2222-4333-8444-000000000000",
		RequestedAt: now, ExpiresAt: now + 1800,
	})
	if err := a.apply(context.Background()); err == nil {
		t.Fatal("download failure must return an error")
	}
	if ran {
		t.Fatal("installer ran despite download failure")
	}
	if res := readReinstallResult(t, cfg); res.State != "failed" ||
		!strings.Contains(res.Message, "دانلود نصاب") {
		t.Fatalf("download-failure result: %+v", res)
	}

	// Leftover .processing from an interrupted run: reported
	// failed, never re-executed.
	a, cfg = reinstallApplierTest(t, runner)
	ran = false
	raw, _ := json.Marshal(reinstallRequest{
		ID:          "11111111-2222-4333-8444-121212121212",
		RequestedAt: now, ExpiresAt: now + 1800,
	})
	if err := os.WriteFile(cfg.reinstallProcessingPath(), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := a.apply(context.Background()); err == nil {
		t.Fatal("interrupted reinstall must return an error")
	}
	if ran {
		t.Fatal("interrupted reinstall re-executed")
	}
	if res := readReinstallResult(t, cfg); res.State != "failed" ||
		!strings.Contains(res.Message, "نیمه‌کاره") {
		t.Fatalf("interrupted result: %+v", res)
	}
	if _, err := os.Lstat(cfg.reinstallProcessingPath()); !os.IsNotExist(err) {
		t.Fatal("processing leftover not removed")
	}
}

// A fresh token from a panel reinstall rotates only the
// requesting connection; the other customer's token is untouched.
func TestRotateCredentialsForPanelScopesToken(t *testing.T) {
	panelA := &fakeRotatePanel{oldCred: "old-token-a", newCred: "new-token-a"}
	panelB := &fakeRotatePanel{oldCred: "old-token-b", newCred: "new-token-b"}
	srvA := httptest.NewServer(panelA.handler())
	defer srvA.Close()
	srvB := httptest.NewServer(panelB.handler())
	defer srvB.Close()
	dir := t.TempDir()
	cfg := &InstanceConfig{
		Name: "gw", Mode: ModeGateway, DataDir: dir, InstanceID: "inst",
		Panels: []PanelConnectionConfig{
			rotateTestConn(t, dir, "alpha", srvA.URL, "old-token-a", true),
			rotateTestConn(t, dir, "beta", srvB.URL, "old-token-b", true),
		},
	}
	var out strings.Builder
	result, err := RotateCredentialsForPanel(context.Background(), cfg, &out, "alpha")
	if err != nil {
		t.Fatalf("scoped rotate: %v", err)
	}
	if len(result.Rotated) != 1 || !panelA.committed || panelB.prepared || panelB.committed {
		t.Fatalf("result=%+v a=%+v b=%+v", result, panelA, panelB)
	}
	if cred := readCred(t, dir, "alpha"); cred.Credential != "new-token-a" {
		t.Fatalf("alpha credential: %+v", cred)
	}
	if cred := readCred(t, dir, "beta"); cred.Credential != "old-token-b" {
		t.Fatalf("beta token must be untouched: %+v", cred)
	}
	if _, err := RotateCredentialsForPanel(context.Background(), cfg, &out, "missing"); err == nil {
		t.Fatal("unknown panel must fail")
	}
}
