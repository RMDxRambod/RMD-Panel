package nodeagent

import (
	"context"
	"encoding/json"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Panel-requested upstream benchmark, node side: dedupe by id
// (including superseded ids), expiry, real per-upstream samples
// with median latency and honest hits/errors, running then
// terminal reported over heartbeat, one run at a time across
// connections, and honest Persian failures — never a fake
// latency.

func benchmarkTestAgent(t *testing.T, upstreams []string) (*Agent, *panelConnection) {
	t.Helper()
	dir := t.TempDir()
	cfg := &InstanceConfig{Name: "node1", DataDir: dir, Upstreams: upstreams}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	a := &Agent{cfg: cfg, tenants: map[string]*tenantRuntime{}, startedAt: time.Now()}
	conn := &panelConnection{agent: a, cfg: cfg, state: "serving", enabled: true}
	a.connections = []*panelConnection{conn}
	return a, conn
}

func benchmarkDirective(id string) *BenchmarkDirective {
	now := time.Now().Unix()
	return &BenchmarkDirective{ID: id, RequestedAt: now, ExpiresAt: now + 600}
}

func waitBenchmarkState(t *testing.T, conn *panelConnection, want string) *benchmarkState {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := loadBenchmarkState(conn.cfg.benchmarkStatePath())
		if err == nil && st != nil && st.State == want {
			return st
		}
		time.Sleep(5 * time.Millisecond)
	}
	st, _ := loadBenchmarkState(conn.cfg.benchmarkStatePath())
	t.Fatalf("benchmark state never became %q: %+v", want, st)
	return nil
}

func TestBenchmarkDirectiveRunsAndReportsMedian(t *testing.T) {
	a, conn := benchmarkTestAgent(t, []string{"8.8.8.8", "1.1.1.1:53", "1.1.1.1"})
	var calls atomic.Int64
	var mu sync.Mutex
	samples := map[string][]time.Duration{
		"1.1.1.1:53": {10 * time.Millisecond, 30 * time.Millisecond, 20 * time.Millisecond},
	}
	a.benchmarkProbe = func(ctx context.Context, addr string) (time.Duration, bool) {
		calls.Add(1)
		mu.Lock()
		defer mu.Unlock()
		if queue := samples[addr]; len(queue) > 0 {
			dur := queue[0]
			samples[addr] = queue[1:]
			return dur, true
		}
		return 0, false // 8.8.8.8 never answers
	}
	d := benchmarkDirective("11111111-2222-4333-8444-555555555555")
	a.handleBenchmarkDirective(context.Background(), conn, nil, d)
	st := waitBenchmarkState(t, conn, "succeeded")
	if len(st.Upstreams) != 2 {
		t.Fatalf("upstreams = %+v, want deduped 2", st.Upstreams)
	}
	// Fastest (only answering) first, median of 10/30/20 = 20ms.
	first := st.Upstreams[0]
	if first.Address != "1.1.1.1" || first.LatencyMs != 20 || first.Hits != 3 || first.Errors != 0 {
		t.Fatalf("first upstream = %+v", first)
	}
	second := st.Upstreams[1]
	if second.Address != "8.8.8.8" || second.LatencyMs != 0 || second.Hits != 0 || second.Errors != 3 {
		t.Fatalf("second upstream = %+v", second)
	}
	if !strings.Contains(st.Message, "میانه") {
		t.Fatalf("message does not state the median: %q", st.Message)
	}
	result := a.benchmarkResultFor(conn)
	if result == nil || result.ID != d.ID || result.State != "succeeded" ||
		len(result.Upstreams) != 2 || result.UpdatedAt <= 0 {
		t.Fatalf("reported result = %+v", result)
	}
	// The wire shape is exactly the panel contract.
	raw, err := json.Marshal(HeartbeatRequest{BenchmarkResult: result})
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]any
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatal(err)
	}
	report, _ := wire["benchmark_result"].(map[string]any)
	if report == nil || report["id"] != d.ID || report["state"] != "succeeded" {
		t.Fatalf("wire benchmark_result = %v", wire["benchmark_result"])
	}
	ups, _ := report["upstreams"].([]any)
	if len(ups) != 2 {
		t.Fatalf("wire upstreams = %v", report["upstreams"])
	}
	row, _ := ups[0].(map[string]any)
	if row["address"] != "1.1.1.1" || row["latency_ms"] != float64(20) ||
		row["hits"] != float64(3) || row["errors"] != float64(0) {
		t.Fatalf("wire upstream row = %v", row)
	}

	// Same id re-delivered: deduped, no second run.
	before := calls.Load()
	a.handleBenchmarkDirective(context.Background(), conn, nil, d)
	if calls.Load() != before {
		t.Fatal("duplicate directive probed again")
	}
	// A fresh id runs; afterwards the superseded id is still
	// deduped from the recent-id history.
	d2 := benchmarkDirective("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
	a.handleBenchmarkDirective(context.Background(), conn, nil, d2)
	waitBenchmarkState(t, conn, "failed") // 1.1.1.1 samples exhausted: all fail now
	before = calls.Load()
	a.handleBenchmarkDirective(context.Background(), conn, nil, d)
	if calls.Load() != before {
		t.Fatal("superseded directive probed again")
	}
	if transient := a.benchmarkResultFor(conn); transient == nil ||
		transient.ID != d.ID || transient.State != "failed" {
		t.Fatalf("superseded refusal = %+v", transient)
	}
}

func TestBenchmarkDirectiveExpiredDisabledAndNoUpstreams(t *testing.T) {
	now := time.Now().Unix()
	var calls atomic.Int64
	probe := func(ctx context.Context, addr string) (time.Duration, bool) {
		calls.Add(1)
		return time.Millisecond, true
	}

	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1"})
	a.benchmarkProbe = probe
	expired := &BenchmarkDirective{
		ID:          "11111111-2222-4333-8444-666666666666",
		RequestedAt: now - 1200, ExpiresAt: now - 60,
	}
	a.handleBenchmarkDirective(context.Background(), conn, nil, expired)
	st := waitBenchmarkState(t, conn, "failed")
	if !strings.Contains(st.Message, "مهلت") {
		t.Fatalf("expired message = %q", st.Message)
	}

	a2, conn2 := benchmarkTestAgent(t, []string{"1.1.1.1"})
	a2.benchmarkProbe = probe
	conn2.enabled = false
	a2.handleBenchmarkDirective(context.Background(), conn2, nil,
		benchmarkDirective("11111111-2222-4333-8444-777777777777"))
	if st := waitBenchmarkState(t, conn2, "failed"); !strings.Contains(st.Message, "غیرفعال") {
		t.Fatalf("disabled message = %q", st.Message)
	}

	a3, conn3 := benchmarkTestAgent(t, nil)
	a3.benchmarkProbe = probe
	a3.handleBenchmarkDirective(context.Background(), conn3, nil,
		benchmarkDirective("11111111-2222-4333-8444-888888888888"))
	if st := waitBenchmarkState(t, conn3, "failed"); !strings.Contains(st.Message, "آپ‌استریمی") {
		t.Fatalf("no-upstreams message = %q", st.Message)
	}

	if calls.Load() != 0 {
		t.Fatalf("refused directives probed %d times", calls.Load())
	}
	// A non-uuid id is ignored outright: answering it would
	// poison the panel's heartbeat parser.
	a4, conn4 := benchmarkTestAgent(t, []string{"1.1.1.1"})
	a4.benchmarkProbe = probe
	a4.handleBenchmarkDirective(context.Background(), conn4, nil,
		&BenchmarkDirective{ID: "not-a-uuid", RequestedAt: now, ExpiresAt: now + 600})
	if _, err := os.Lstat(conn4.cfg.benchmarkStatePath()); !os.IsNotExist(err) {
		t.Fatal("invalid-id directive wrote state")
	}
	if result := a4.benchmarkResultFor(conn4); result != nil {
		t.Fatalf("invalid-id directive reported %+v", result)
	}
}

func TestBenchmarkAllUpstreamsFailHonestly(t *testing.T) {
	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1", "9.9.9.9"})
	a.benchmarkProbe = func(ctx context.Context, addr string) (time.Duration, bool) {
		return 0, false
	}
	a.handleBenchmarkDirective(context.Background(), conn, nil,
		benchmarkDirective("11111111-2222-4333-8444-999999999999"))
	st := waitBenchmarkState(t, conn, "failed")
	if len(st.Upstreams) != 2 {
		t.Fatalf("upstreams = %+v", st.Upstreams)
	}
	for _, up := range st.Upstreams {
		if up.Hits != 0 || up.Errors != benchmarkSamples || up.LatencyMs != 0 {
			t.Fatalf("failed upstream row = %+v", up)
		}
	}
	if !strings.Contains(st.Message, "ناموفق") {
		t.Fatalf("message = %q", st.Message)
	}
}

func TestBenchmarkOneRunAtATimeAcrossConnections(t *testing.T) {
	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1"})
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	a.benchmarkProbe = func(ctx context.Context, addr string) (time.Duration, bool) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return 5 * time.Millisecond, true
	}
	d := benchmarkDirective("11111111-2222-4333-8444-aaaaaaaaaaaa")
	a.handleBenchmarkDirective(context.Background(), conn, nil, d)
	<-entered
	if result := a.benchmarkResultFor(conn); result == nil || result.State != "running" {
		t.Fatalf("running report = %+v", result)
	}
	// Same connection, different id: transient failed, the
	// running request keeps its state.
	other := benchmarkDirective("aaaaaaaa-bbbb-4ccc-8ddd-ffffffffffff")
	a.handleBenchmarkDirective(context.Background(), conn, nil, other)
	if transient := a.benchmarkResultFor(conn); transient == nil ||
		transient.ID != other.ID || transient.State != "failed" {
		t.Fatalf("busy refusal = %+v", transient)
	}
	if st, _ := loadBenchmarkState(conn.cfg.benchmarkStatePath()); st == nil ||
		st.ID != d.ID || st.State != "running" {
		t.Fatalf("running state overwritten: %+v", st)
	}
	// Another connection on the shared instance: persisted
	// failed, never a second concurrent run.
	dir2 := t.TempDir()
	cfg2 := &InstanceConfig{Name: "node1", DataDir: dir2, Upstreams: []string{"8.8.8.8"}}
	conn2 := &panelConnection{agent: a, name: "beta", cfg: cfg2, state: "serving", enabled: true}
	a.connections = append(a.connections, conn2)
	third := benchmarkDirective("bbbbbbbb-cccc-4ddd-8eee-000000000000")
	a.handleBenchmarkDirective(context.Background(), conn2, nil, third)
	if st := waitBenchmarkState(t, conn2, "failed"); st.ID != third.ID ||
		!strings.Contains(st.Message, "در حال انجام") {
		t.Fatalf("other-connection refusal = %+v", st)
	}
	close(release)
	waitBenchmarkState(t, conn, "succeeded")
}

func TestBenchmarkStuckRunningExpiresHonestly(t *testing.T) {
	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1"})
	now := time.Now().Unix()
	st := &benchmarkState{
		ID: "11111111-2222-4333-8444-bbbbbbbbbbbb", State: "running",
		Message:     "بنچمارک آپ‌استریم‌ها روی نود در حال انجام است.",
		RequestedAt: now - 3600, ExpiresAt: now - 3000,
		StartedAt: now - 3600, UpdatedAt: now - 3600,
	}
	if err := saveBenchmarkState(conn.cfg.benchmarkStatePath(), st); err != nil {
		t.Fatal(err)
	}
	result := a.benchmarkResultFor(conn)
	if result == nil || result.State != "failed" ||
		!strings.Contains(result.Message, "نامشخص") {
		t.Fatalf("stuck running report = %+v", result)
	}
}

// The full heartbeat path: the directive rides the heartbeat
// response, running is reported immediately, and the terminal
// result follows on its own heartbeat — pending -> running ->
// succeeded, exactly what the panel records.
func TestBenchmarkHeartbeatDirectiveRunningThenResult(t *testing.T) {
	central := &fakeCentral{}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()

	a, conn := benchmarkTestAgent(t, []string{"1.1.1.1"})
	a.benchmarkProbe = func(ctx context.Context, addr string) (time.Duration, bool) {
		return 12 * time.Millisecond, true
	}
	conn.client = &centralClient{baseURL: srv.URL, http: srv.Client()}
	conn.instanceID = "inst-1"
	conn.cred = &Credential{NodeID: "gw-1", Credential: "cred", InstanceID: "inst-1", Approved: true}
	conn.hasApplied = true
	id := "11111111-2222-4333-8444-cccccccccccc"
	now := time.Now().Unix()
	central.mu.Lock()
	central.hbQueue = append(central.hbQueue, map[string]any{
		"status": "ok", "enabled": true,
		"benchmark": map[string]any{
			"id": id, "requested_at": now, "expires_at": now + 600,
		},
	})
	central.mu.Unlock()

	if err := a.heartbeatConnectionOnce(context.Background(), conn); err != nil {
		t.Fatal(err)
	}
	// hbReqs: [directive heartbeat, running report, result report]
	deadline := time.Now().Add(10 * time.Second)
	for {
		central.mu.Lock()
		reqs := append([]HeartbeatRequest(nil), central.hbReqs...)
		central.mu.Unlock()
		if len(reqs) >= 3 {
			if reqs[0].BenchmarkResult != nil {
				t.Fatalf("first heartbeat already reported %+v", reqs[0].BenchmarkResult)
			}
			if reqs[1].BenchmarkResult == nil || reqs[1].BenchmarkResult.ID != id ||
				reqs[1].BenchmarkResult.State != "running" {
				t.Fatalf("second heartbeat = %+v, want running", reqs[1].BenchmarkResult)
			}
			final := reqs[2].BenchmarkResult
			if final == nil || final.ID != id || final.State != "succeeded" ||
				len(final.Upstreams) != 1 || final.Upstreams[0].Address != "1.1.1.1" ||
				final.Upstreams[0].LatencyMs != 12 || final.Upstreams[0].Hits != 3 {
				t.Fatalf("third heartbeat = %+v, want succeeded result", final)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("only %d heartbeats arrived", len(reqs))
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// The real probe against a real loopback DNS server: a proper
// answer is a hit, REFUSED and a mismatched question are errors.
func TestProbeUpstreamDNSRealServer(t *testing.T) {
	mode := atomic.Int64{} // 0 ok, 1 refused, 2 wrong question
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	pinged := make(chan struct{}, 1)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if n == 1 { // sandbox UDP pre-check ping
				select {
				case pinged <- struct{}{}:
				default:
				}
				continue
			}
			req := new(dns.Msg)
			if err := req.Unpack(buf[:n]); err != nil || len(req.Question) == 0 {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(req)
			switch mode.Load() {
			case 1:
				resp.Rcode = dns.RcodeRefused
			case 2:
				resp.Question[0].Name = "other.example."
			default:
				resp.Answer = append(resp.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: req.Question[0].Name,
						Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A: net.IPv4(127, 0, 0, 1),
				})
			}
			if raw, err := resp.Pack(); err == nil {
				_, _ = pc.WriteToUDP(raw, from)
			}
		}
	}()
	addr := pc.LocalAddr().String()
	// This sandbox silently drops UDP sendto (the pool's own
	// loopback tests time out here too); skip honestly there,
	// run everywhere UDP really works.
	if udpConn, err := net.Dial("udp", addr); err == nil {
		_, _ = udpConn.Write([]byte{0})
		_ = udpConn.Close()
	}
	select {
	case <-pinged:
	case <-time.After(500 * time.Millisecond):
		t.Skip("UDP loopback does not deliver in this sandbox")
	}
	// The reply path (unconnected sendto) is what this sandbox
	// blocks; verify a full exchange works before asserting.
	preMsg := new(dns.Msg)
	preMsg.SetQuestion("cloudflare.com.", dns.TypeA)
	preClient := &dns.Client{Net: "udp", Timeout: 500 * time.Millisecond}
	if _, _, err := preClient.Exchange(preMsg, addr); err != nil {
		t.Skipf("UDP DNS exchange does not work in this sandbox: %v", err)
	}

	if dur, ok := probeUpstreamDNS(context.Background(), addr); !ok || dur <= 0 {
		t.Fatalf("good answer: dur=%v ok=%v", dur, ok)
	}
	mode.Store(1)
	if _, ok := probeUpstreamDNS(context.Background(), addr); ok {
		t.Fatal("REFUSED counted as a hit")
	}
	mode.Store(2)
	if _, ok := probeUpstreamDNS(context.Background(), addr); ok {
		t.Fatal("mismatched question counted as a hit")
	}
}
