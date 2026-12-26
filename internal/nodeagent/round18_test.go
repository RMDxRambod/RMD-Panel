//go:build !windows

package nodeagent

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// Round 18 regressions: install/node audit.
// 3 panel reinstall budget + TERM-before-KILL, 7 benchmark
// panel clock + slot-after-persist.

// 7a: directive stamps are panel-clock. A node clock an hour
// behind the panel (server_time ahead) must not expire a fresh
// directive, and report stamps align to the panel clock.
func TestRound18BenchmarkPanelClockSkew(t *testing.T) {
	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1"})
	a.benchmarkProbe = func(ctx context.Context, addr string) (time.Duration, bool) {
		return 5 * time.Millisecond, true
	}
	now := time.Now().Unix()
	serverTime := now + 3600 // panel clock 1h ahead of node
	d := &BenchmarkDirective{
		ID:          "18181818-2222-4333-8444-555555555555",
		RequestedAt: serverTime - 60,
		ExpiresAt:   serverTime + 540,
	}
	a.handleBenchmarkDirectiveAt(context.Background(), conn, nil, d, serverTime)
	st := waitBenchmarkState(t, conn, "succeeded")
	if st.ClockOffsetSec < 3590 || st.ClockOffsetSec > 3610 {
		t.Fatalf("clock offset = %d, want ~3600", st.ClockOffsetSec)
	}
	if st.UpdatedAt < d.RequestedAt || st.UpdatedAt > serverTime+60 {
		t.Fatalf("updated_at %d not panel-aligned (requested %d, server %d)",
			st.UpdatedAt, d.RequestedAt, serverTime)
	}
	// StartedAt stays node-local for the running-expiry duration.
	if st.StartedAt < now-5 || st.StartedAt > now+60 {
		t.Fatalf("started_at %d not node-local (now %d)", st.StartedAt, now)
	}
}

// 7b: expiry is judged in panel time too: a directive already
// expired on the panel clock fails even though the node clock
// (behind) would still call it fresh.
func TestRound18BenchmarkExpiredInPanelTime(t *testing.T) {
	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1"})
	ran := false
	a.benchmarkProbe = func(ctx context.Context, addr string) (time.Duration, bool) {
		ran = true
		return time.Millisecond, true
	}
	now := time.Now().Unix()
	serverTime := now + 3600
	d := &BenchmarkDirective{
		ID:          "28282828-2222-4333-8444-555555555555",
		RequestedAt: serverTime - 1200,
		ExpiresAt:   serverTime - 60, // expired panel-side, fresh node-side
	}
	a.handleBenchmarkDirectiveAt(context.Background(), conn, nil, d, serverTime)
	st := waitBenchmarkState(t, conn, "failed")
	if ran {
		t.Fatal("expired directive was probed")
	}
	if !strings.Contains(st.Message, "مهلت") {
		t.Fatalf("message = %q", st.Message)
	}
}

// 7c: the instance-wide slot is held across the terminal
// persist. A directive arriving in that window must not be
// accepted (its running record would be overwritten by the old
// run's terminal save); it is refused busy, and a later fresh
// directive runs normally with the old id in its history.
func TestRound18BenchmarkSlotHeldAcrossPersist(t *testing.T) {
	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1"})
	a.benchmarkProbe = func(ctx context.Context, addr string) (time.Duration, bool) {
		return time.Millisecond, true
	}
	entered := make(chan struct{})
	release := make(chan struct{})
	var hookOnce sync.Once
	benchmarkBeforeTerminalPersist = func() {
		hookOnce.Do(func() {
			close(entered)
			<-release
		})
	}
	defer func() { benchmarkBeforeTerminalPersist = nil }()

	first := benchmarkDirective("38383838-2222-4333-8444-555555555555")
	a.handleBenchmarkDirective(context.Background(), conn, nil, first)
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("terminal persist never reached")
	}
	// While the persist is in flight the slot is still held:
	// a second directive on this connection is refused, and the
	// stored record is still the first run's.
	second := benchmarkDirective("48484848-2222-4333-8444-555555555555")
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.handleBenchmarkDirective(context.Background(), conn, nil, second)
	}()
	select {
	case <-done:
		t.Fatal("second directive was handled during terminal persist")
	case <-time.After(150 * time.Millisecond):
	}
	close(release)
	<-done
	// The second directive is only handled after the first
	// terminal persist: it runs and succeeds, with the first id
	// folded into its history -- proof the first persist landed
	// before the second acceptance instead of overwriting it.
	// The hook stays installed (hookOnce makes it inert for
	// the second run) until the deferred clear: nil-ing it
	// here would race the second runBenchmark reading it.
	deadline := time.Now().Add(5 * time.Second)
	var st *benchmarkState
	for time.Now().Before(deadline) {
		st, _ = loadBenchmarkState(conn.cfg.benchmarkStatePath())
		if st != nil && st.ID == second.ID && st.State == "succeeded" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if st == nil || st.ID != second.ID || st.State != "succeeded" {
		t.Fatalf("state = %+v, want second succeeded", st)
	}
	found := false
	for _, id := range st.RecentIDs {
		if id == first.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("recent ids %v missing first (persist overwrote acceptance)", st.RecentIDs)
	}

}

// 7d: an orphaned running record whose StartedAt is in the
// future (clock jumped backwards / restart) expires honestly
// instead of reporting running forever.
func TestRound18BenchmarkOrphanFutureStartedExpires(t *testing.T) {
	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1"})
	st := &benchmarkState{
		ID: "68686868-2222-4333-8444-555555555555", State: "running",
		StartedAt: time.Now().Unix() + 3600,
		UpdatedAt: time.Now().Unix() + 3600,
	}
	if err := saveBenchmarkState(conn.cfg.benchmarkStatePath(), st); err != nil {
		t.Fatal(err)
	}
	res := a.benchmarkResultFor(conn)
	if res == nil || res.State != "failed" {
		t.Fatalf("result = %+v, want failed", res)
	}
}

// 3a: cancel sends SIGTERM to the process group first so the
// installer trap can roll back; SIGKILL only after the grace.
func TestRound18CommandKillTermBeforeKill(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/bash", "-c",
		`trap 'echo termed; exit 42' TERM; echo ready; while :; do sleep 1; done`)
	prepareCommandKill(cmd, 5*time.Second)
	start := time.Now()
	out, err := cmd.Output()
	if err == nil {
		t.Fatal("expected non-zero exit")
	}
	if !strings.Contains(string(out), "termed") {
		t.Fatalf("child never saw SIGTERM (instant SIGKILL?): %q", out)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatalf("TERM grace not honoured promptly: %v", time.Since(start))
	}
}

// 3b: a child ignoring SIGTERM is SIGKILLed after the grace,
// not left hanging the applier.
func TestRound18CommandKillEscalatesAfterGrace(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/bash", "-c",
		`trap '' TERM; echo ready; while :; do sleep 1; done`)
	prepareCommandKill(cmd, 400*time.Millisecond)
	start := time.Now()
	_, err := cmd.Output()
	if err == nil {
		t.Fatal("expected kill")
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("ignored-TERM child hung past grace: %v", elapsed)
	}
}

// 3c: one shared budget: flock + installer download + run +
// TERM grace + queue fits the unit timeout, and the agent
// running expiry covers the unit window plus its stop tail.
// The installer child gets our deadline, never an ambient one.
func TestRound18ReinstallBudgetAccounting(t *testing.T) {
	total := reinstallHelperFlockWait + reinstallDownloadTimeout +
		reinstallRunTimeout + reinstallKillGrace + 15*time.Second
	if total >= reinstallUnitTimeout {
		t.Fatalf("phases %v do not fit unit timeout %v", total, reinstallUnitTimeout)
	}
	if reinstallRunningTimeout <= reinstallUnitTimeout+660*time.Second {
		t.Fatalf("running expiry %v does not cover unit %v + stop tail",
			reinstallRunningTimeout, reinstallUnitTimeout)
	}
	t.Setenv("RMD_NODE_INSTALLER_DEADLINE_EPOCH", "123")
	env := reinstallChildEnv(9999999999)
	joined := strings.Join(env, "\n")
	if !strings.Contains(joined, "RMD_NODE_INSTALLER_DEADLINE_EPOCH=9999999999") {
		t.Fatal("deadline not passed to installer child")
	}
	if strings.Contains(joined, "RMD_NODE_INSTALLER_DEADLINE_EPOCH=123") {
		t.Fatal("ambient deadline leaked to installer child")
	}
	if strings.Contains(strings.Join(reinstallChildEnv(0), "\n"),
		"RMD_NODE_INSTALLER_DEADLINE_EPOCH") {
		t.Fatal("deadline set when none was given")
	}
	_ = os.Getenv
}
