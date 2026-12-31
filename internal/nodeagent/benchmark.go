package nodeagent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Panel-requested upstream benchmark (بنچمارک آپ‌استریم از داخل پنل),
// node side.
//
// Contract (both panels speak exactly this):
//
//	panel -> node (heartbeat response):
//	  "benchmark": {"id":"<uuid>","requested_at":<unix>,
//	                "expires_at":<unix>}
//	node -> panel (heartbeat request):
//	  "benchmark_result": {"id":"<same id>",
//	    "state":"running|succeeded|failed",
//	    "message":"<short Persian>","updated_at":<unix>,
//	    "upstreams":[{"address":"1.1.1.1","latency_ms":12.3,
//	                  "hits":3,"errors":0}]}
//
// The pending window is ten minutes panel-side; a directive that
// arrives after its expiry is reported failed, never run late. The
// directive is deduped by id in a persistent per-connection state
// file (plus a short recent-id history, so a superseded request
// replayed later is not run again either). The benchmark itself is
// real DNS queries against the upstreams of the current config —
// this connection's tenants' effective upstreams, never another
// customer's — a few samples each, bounded concurrency and
// timeouts, off the serving path: it does not touch the pool
// stats, the cache or any listener. latency_ms is the median of
// the successful samples (0 when none succeeded); hits/errors
// count the samples honestly. Running is reported as soon as the
// directive is accepted and the terminal result as soon as it
// lands, each with an immediate heartbeat on top of the regular
// cadence; a failure is a Persian failed, never a fake latency.

type BenchmarkDirective struct {
	ID          string `json:"id"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
}

type BenchmarkUpstreamResult struct {
	Address   string  `json:"address"`
	LatencyMs float64 `json:"latency_ms"`
	Hits      int     `json:"hits"`
	Errors    int     `json:"errors"`
}

type BenchmarkResult struct {
	ID        string                    `json:"id"`
	State     string                    `json:"state"` // running|succeeded|failed
	Message   string                    `json:"message"`
	UpdatedAt int64                     `json:"updated_at"`
	Upstreams []BenchmarkUpstreamResult `json:"upstreams"`
}

// benchmarkState is the persistent dedupe + report record for the
// latest directive this connection accepted. RecentIDs remembers
// superseded ids so an old directive replayed after a newer one
// finished is still never executed twice.
type benchmarkState struct {
	ID          string `json:"id"`
	State       string `json:"state"`
	Message     string `json:"message"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
	StartedAt   int64  `json:"started_at"`
	UpdatedAt   int64  `json:"updated_at"`
	// ClockOffsetSec is panel-clock minus node-clock at accept
	// time (round 18): UpdatedAt stamps are panel-aligned so a
	// skewed node clock cannot make every report look stale or
	// future-dated to the panel, while StartedAt stays node-local
	// for the running-expiry duration.
	ClockOffsetSec int64                     `json:"clock_offset_sec,omitempty"`
	Upstreams      []BenchmarkUpstreamResult `json:"upstreams,omitempty"`
	RecentIDs      []string                  `json:"recent_ids,omitempty"`
}

const (
	// Samples per upstream: enough for a median that one slow or
	// lost packet cannot fake, few enough to stay invisible.
	benchmarkSamples = 3
	// Concurrent upstream probes, instance-wide (one benchmark at
	// a time across connections, see benchmarkRunning).
	benchmarkConcurrency = 8
	// Per-query timeout, the same 2s the serving pool uses.
	benchmarkQueryTimeout = 2 * time.Second
	// Whole-run ceiling: 32 upstreams / 8 concurrent x 3 samples
	// x 2s is 24s worst case; 60s leaves slack without ever
	// approaching the panel's ten-minute running deadline.
	benchmarkOverallTimeout = 60 * time.Second
	// A stored running state older than this with no outcome is
	// reported failed/unknown instead of running forever (the
	// process restarted mid-run, or a probe hung past its
	// timeouts).
	benchmarkRunningExpiry = 3 * time.Minute
	// Contract cap: at most 32 upstreams are ever reported.
	maxBenchmarkUpstreams = 32
	// Superseded ids remembered for dedupe.
	benchmarkRecentIDs = 16
)

// The panel mints uuid ids and its heartbeat parser rejects a
// benchmark_result whose id is not one — reporting anything else
// would poison the whole heartbeat, so a non-uuid directive is
// ignored outright instead of answered.
var benchmarkIDPattern = regexp.MustCompile(
	`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func (c *InstanceConfig) benchmarkStatePath() string {
	return filepath.Join(c.DataDir, "benchmark-state.json")
}

func loadBenchmarkState(path string) (*benchmarkState, error) {
	raw, err := readStateFileBounded(path, 64<<10)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var st benchmarkState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("benchmark state is corrupt: %w", err)
	}
	if !benchmarkIDPattern.MatchString(st.ID) {
		return nil, fmt.Errorf("benchmark state has an invalid id")
	}
	switch st.State {
	case "running", "succeeded", "failed":
	default:
		return nil, fmt.Errorf("benchmark state has an invalid state %q", st.State)
	}
	if len(st.Upstreams) > maxBenchmarkUpstreams {
		st.Upstreams = st.Upstreams[:maxBenchmarkUpstreams]
	}
	if len(st.RecentIDs) > benchmarkRecentIDs {
		st.RecentIDs = st.RecentIDs[len(st.RecentIDs)-benchmarkRecentIDs:]
	}
	return &st, nil
}

func saveBenchmarkState(path string, st *benchmarkState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, raw, 0o600)
}

// recentBenchmarkIDs folds the previous record's id into its
// history for the next record.
func recentBenchmarkIDs(prev *benchmarkState) []string {
	if prev == nil {
		return nil
	}
	out := append([]string(nil), prev.RecentIDs...)
	if prev.ID != "" {
		out = append(out, prev.ID)
	}
	if len(out) > benchmarkRecentIDs {
		out = out[len(out)-benchmarkRecentIDs:]
	}
	return out
}

// benchmarkResultFor returns the result this connection reports in
// its heartbeat, expiring a stuck running state honestly. Nil
// when no directive was ever accepted (the field is then omitted).
func (a *Agent) benchmarkResultFor(conn *panelConnection) *BenchmarkResult {
	a.mu.Lock()
	transient := conn.benchmarkTransient
	conn.benchmarkTransient = nil
	a.mu.Unlock()
	if transient != nil {
		return transient
	}
	// Round 18: the expiry load-check-save runs under
	// benchmarkMu, the same lock directive acceptance and the
	// terminal persist hold. Unlocked, an expiry save could land
	// on top of a just-accepted newer running record (or a
	// terminal result) and resurrect the old id as current.
	a.benchmarkMu.Lock()
	st, err := loadBenchmarkState(conn.cfg.benchmarkStatePath())
	if err != nil {
		a.benchmarkMu.Unlock()
		log.Printf("[Node] panel %s: %v", conn.label(), err)
		return nil
	}
	if st == nil {
		a.benchmarkMu.Unlock()
		return nil
	}
	if st.State == "running" {
		started := st.StartedAt
		if started <= 0 {
			started = st.UpdatedAt - st.ClockOffsetSec
		}
		now := time.Now().Unix()
		// Orphaned running record: no live run holds the slot
		// for this connection/id (process restarted mid-run, or
		// the clock jumped backwards so StartedAt sits in the
		// future and the age check below would never fire).
		orphaned := a.benchmarkRunning[conn.name] != st.ID &&
			(started <= 0 || started > now+60)
		if orphaned || (started > 0 && now-started >
			int64(benchmarkRunningExpiry.Seconds())) {
			next := *st
			next.State = "failed"
			next.Message = "بنچمارک آپ‌استریم‌ها در مهلت مقرر تمام نشد و نتیجهٔ آن نامشخص است؛ وضعیت نود را بررسی کنید و در صورت نیاز دوباره از پنل درخواست بدهید."
			next.UpdatedAt = now + st.ClockOffsetSec
			if err := saveBenchmarkState(conn.cfg.benchmarkStatePath(), &next); err != nil {
				log.Printf("[Node] panel %s: saving benchmark expiry failed: %v", conn.label(), err)
			} else {
				st = &next
			}
		}
	}
	a.benchmarkMu.Unlock()
	upstreams := st.Upstreams
	if upstreams == nil {
		upstreams = []BenchmarkUpstreamResult{}
	}
	return &BenchmarkResult{
		ID:        st.ID,
		State:     st.State,
		Message:   st.Message,
		UpdatedAt: st.UpdatedAt,
		Upstreams: append([]BenchmarkUpstreamResult(nil), upstreams...),
	}
}

// benchmarkBeforeTerminalPersist is a test seam fired under
// benchmarkMu just before the terminal persist (round 18 slot
// ordering regression).
var benchmarkBeforeTerminalPersist func()

func (a *Agent) setBenchmarkTransient(conn *panelConnection, result *BenchmarkResult) {
	a.mu.Lock()
	conn.benchmarkTransient = result
	a.mu.Unlock()
}

// persistBenchmarkFailure records a terminal failed state for a
// directive that never started, so its id is deduped too. Caller
// holds benchmarkMu. Returns false when the state could not be
// saved (the caller then reports a one-shot transient instead).
func (a *Agent) persistBenchmarkFailure(conn *panelConnection, prev *benchmarkState, d *BenchmarkDirective, now int64, clockOffset int64, message string) bool {
	st := &benchmarkState{
		ID: d.ID, State: "failed", Message: message,
		RequestedAt: d.RequestedAt, ExpiresAt: d.ExpiresAt,
		StartedAt: now, UpdatedAt: now + clockOffset,
		ClockOffsetSec: clockOffset,
		RecentIDs:      recentBenchmarkIDs(prev),
	}
	if err := saveBenchmarkState(conn.cfg.benchmarkStatePath(), st); err != nil {
		log.Printf("[Node] panel %s: saving benchmark failure failed: %v", conn.label(), err)
		a.setBenchmarkTransient(conn, &BenchmarkResult{
			ID: d.ID, State: "failed", Message: message,
			UpdatedAt: now + clockOffset, Upstreams: []BenchmarkUpstreamResult{},
		})
		return false
	}
	return true
}

// handleBenchmarkDirective accepts (or dedupes/refuses) one panel
// directive for this connection. Called only on an approved
// heartbeat. One benchmark runs at a time on the whole instance:
// a second connection's request is refused failed (persisted, so
// it dedupes), and a second request on the same connection while
// its first is running gets a one-shot transient failed so the
// running request keeps its state and report.
func (a *Agent) handleBenchmarkDirective(ctx context.Context, conn *panelConnection, cred *Credential, d *BenchmarkDirective) {
	a.handleBenchmarkDirectiveAt(ctx, conn, cred, d, 0)
}

// handleBenchmarkDirectiveAt is handleBenchmarkDirective with the
// panel's clock (heartbeat server_time, round 18). Directive
// requested_at/expires_at are panel-clock stamps: judging expiry
// against a skewed node clock made every benchmark on a node
// whose clock ran ahead expire instantly (and a behind clock run
// stale directives late). Expiry is therefore judged in panel
// time when the panel sent it, and report stamps are aligned to
// the panel clock by the same offset. serverTime 0 (old panel)
// keeps the node-clock behaviour.
func (a *Agent) handleBenchmarkDirectiveAt(ctx context.Context, conn *panelConnection, cred *Credential, d *BenchmarkDirective, serverTime int64) {
	if d == nil || !benchmarkIDPattern.MatchString(d.ID) {
		if d != nil {
			log.Printf("[Node] panel %s: ignoring benchmark directive with invalid id", conn.label())
		}
		return
	}
	now := time.Now().Unix()
	var clockOffset int64
	panelNow := now
	if serverTime > 0 {
		clockOffset = serverTime - now
		if clockOffset > 7*24*3600 || clockOffset < -7*24*3600 {
			clockOffset = 0
		} else {
			panelNow = serverTime
		}
	}
	stamp := now + clockOffset

	a.benchmarkMu.Lock()
	st, err := loadBenchmarkState(conn.cfg.benchmarkStatePath())
	if err != nil {
		// Corrupt dedupe state may hide an already-run id:
		// refuse honestly instead of risking a second run.
		log.Printf("[Node] panel %s: %v; refusing benchmark directive", conn.label(), err)
		a.setBenchmarkTransient(conn, &BenchmarkResult{
			ID: d.ID, State: "failed", UpdatedAt: stamp,
			Message:   "بنچمارک آپ‌استریم‌ها شروع نشد: وضعیت ذخیره‌شدهٔ بنچمارک روی نود خراب است؛ وضعیت نود را با پشتیبانی بررسی کنید.",
			Upstreams: []BenchmarkUpstreamResult{},
		})
		a.benchmarkMu.Unlock()
		a.reportBenchmarkNow(ctx, conn, cred)
		return
	}
	if st != nil && st.ID == d.ID {
		// Dedupe: already accepted (or finished). The stored
		// state is what heartbeats report; never run twice.
		a.benchmarkMu.Unlock()
		return
	}
	if st != nil {
		for _, id := range st.RecentIDs {
			if id == d.ID {
				a.setBenchmarkTransient(conn, &BenchmarkResult{
					ID: d.ID, State: "failed", UpdatedAt: stamp,
					Message:   "این درخواست بنچمارک قبلاً روی نود انجام شده است و دوباره اجرا نشد؛ برای اندازه‌گیری تازه از پنل درخواست جدید بدهید.",
					Upstreams: []BenchmarkUpstreamResult{},
				})
				a.benchmarkMu.Unlock()
				a.reportBenchmarkNow(ctx, conn, cred)
				return
			}
		}
	}
	if a.benchmarkRunning[conn.name] != "" {
		// This connection's benchmark is still running: refuse
		// the new id without overwriting the running state.
		a.setBenchmarkTransient(conn, &BenchmarkResult{
			ID: d.ID, State: "failed", UpdatedAt: stamp,
			Message:   "بنچمارک دیگری روی این نود در حال انجام است؛ این درخواست شروع نشد. تا پایان آن صبر کنید و دوباره درخواست بدهید.",
			Upstreams: []BenchmarkUpstreamResult{},
		})
		a.benchmarkMu.Unlock()
		a.reportBenchmarkNow(ctx, conn, cred)
		return
	}
	if d.ExpiresAt > 0 && panelNow > d.ExpiresAt {
		a.persistBenchmarkFailure(conn, st, d, now, clockOffset,
			"مهلت این درخواست بنچمارک گذشته بود و شروع نشد؛ دوباره از پنل درخواست بدهید.")
		a.benchmarkMu.Unlock()
		a.reportBenchmarkNow(ctx, conn, cred)
		return
	}
	if len(a.benchmarkRunning) > 0 {
		a.persistBenchmarkFailure(conn, st, d, now, clockOffset,
			"بنچمارک دیگری روی این سرور مشترک در حال انجام است؛ این درخواست شروع نشد. تا پایان آن صبر کنید و دوباره درخواست بدهید.")
		a.benchmarkMu.Unlock()
		a.reportBenchmarkNow(ctx, conn, cred)
		return
	}
	a.mu.Lock()
	enabled := conn.enabled
	a.mu.Unlock()
	if !enabled {
		a.persistBenchmarkFailure(conn, st, d, now, clockOffset,
			"بنچمارک آپ‌استریم‌ها شروع نشد: این نود در پنل غیرفعال است؛ اول فعالش کنید، بعد دوباره درخواست بدهید.")
		a.benchmarkMu.Unlock()
		a.reportBenchmarkNow(ctx, conn, cred)
		return
	}
	upstreams := a.benchmarkUpstreamsFor(conn)
	if len(upstreams) == 0 {
		a.persistBenchmarkFailure(conn, st, d, now, clockOffset,
			"بنچمارک آپ‌استریم‌ها شروع نشد: در کانفیگ فعلی نود آپ‌استریمی تنظیم نشده است.")
		a.benchmarkMu.Unlock()
		a.reportBenchmarkNow(ctx, conn, cred)
		return
	}
	// Accept: persist running FIRST (dedupe survives a restart),
	// register the single instance-wide slot, then probe off the
	// heartbeat path.
	next := &benchmarkState{
		ID: d.ID, State: "running",
		Message:     "بنچمارک آپ‌استریم‌ها روی نود در حال انجام است.",
		RequestedAt: d.RequestedAt, ExpiresAt: d.ExpiresAt,
		StartedAt: now, UpdatedAt: stamp,
		ClockOffsetSec: clockOffset,
		RecentIDs:      recentBenchmarkIDs(st),
	}
	if err := saveBenchmarkState(conn.cfg.benchmarkStatePath(), next); err != nil {
		log.Printf("[Node] panel %s: saving benchmark state failed: %v", conn.label(), err)
		a.setBenchmarkTransient(conn, &BenchmarkResult{
			ID: d.ID, State: "failed", UpdatedAt: stamp,
			Message:   "بنچمارک آپ‌استریم‌ها شروع نشد: وضعیت آن روی نود ذخیره نشد؛ فضای دیسک و وضعیت نود را بررسی کنید.",
			Upstreams: []BenchmarkUpstreamResult{},
		})
		a.benchmarkMu.Unlock()
		a.reportBenchmarkNow(ctx, conn, cred)
		return
	}
	if a.benchmarkRunning == nil {
		a.benchmarkRunning = map[string]string{}
	}
	a.benchmarkRunning[conn.name] = d.ID
	probe := a.benchmarkProbe
	a.benchmarkMu.Unlock()

	log.Printf("[Node] panel %s: benchmark %s accepted (%d upstreams)",
		conn.label(), d.ID, len(upstreams))
	// Report running immediately, before the probes finish, so
	// the panel sees pending -> running -> terminal even when
	// the run is faster than the heartbeat cadence.
	a.reportBenchmarkNow(ctx, conn, cred)
	go a.runBenchmark(conn, d.ID, upstreams, probe)
}

// runBenchmark probes the upstreams and persists + reports the
// terminal result. It runs on its own goroutine with its own
// deadline; the serving path never waits for it.
func (a *Agent) runBenchmark(conn *panelConnection, id string, upstreams []string, probe func(context.Context, string) (time.Duration, bool)) {
	if probe == nil {
		probe = probeUpstreamDNS
	}
	ctx, cancel := context.WithTimeout(context.Background(), benchmarkOverallTimeout)
	results := benchmarkUpstreams(ctx, upstreams, probe)
	cancel()

	anyHit, anyMiss := false, false
	for _, r := range results {
		if r.Hits > 0 {
			anyHit = true
		} else {
			anyMiss = true
		}
	}
	state, message := "succeeded",
		"بنچمارک آپ‌استریم‌ها انجام شد؛ تأخیر هر آپ‌استریم میانهٔ نمونه‌های موفق آن است."
	if anyMiss {
		message = "بنچمارک آپ‌استریم‌ها انجام شد؛ بعضی آپ‌استریم‌ها پاسخ ندادند و خطاهایشان در نتیجه آمده است. تأخیر هر آپ‌استریم میانهٔ نمونه‌های موفق آن است."
	}
	if !anyHit {
		state = "failed"
		message = "بنچمارک آپ‌استریم‌ها ناموفق بود: هیچ آپ‌استریمی به کوئری DNS پاسخ نداد؛ اتصال خروجی نود و آپ‌استریم‌ها را بررسی کنید."
	}

	// Round 18: persist the terminal state FIRST, under
	// benchmarkMu, and free the instance-wide slot only after
	// the persist. The old order freed the slot first and then
	// did an unlocked load-check-save: a fresh directive could
	// be accepted in between and persist its running record,
	// which the old run's save then overwrote with its terminal
	// state -- the new request vanished from the dedupe record
	// and its own finish found a foreign id and persisted
	// nothing. Holding the slot across the (fast, local) persist
	// only refuses a directive that arrives in that instant as
	// busy, honestly and deduped.
	// Persist only over our own running record: a stuck-running
	// expiry must not be overwritten by a late finish.
	a.benchmarkMu.Lock()
	if benchmarkBeforeTerminalPersist != nil {
		benchmarkBeforeTerminalPersist()
	}
	now := time.Now().Unix()
	if st, err := loadBenchmarkState(conn.cfg.benchmarkStatePath()); err == nil &&
		st != nil && st.ID == id && st.State == "running" {
		st.State = state
		st.Message = message
		st.UpdatedAt = now + st.ClockOffsetSec
		st.Upstreams = results
		if err := saveBenchmarkState(conn.cfg.benchmarkStatePath(), st); err != nil {
			log.Printf("[Node] panel %s: saving benchmark result failed: %v", conn.label(), err)
		}
	}
	if a.benchmarkRunning[conn.name] == id {
		delete(a.benchmarkRunning, conn.name)
	}
	a.benchmarkMu.Unlock()
	log.Printf("[Node] panel %s: benchmark %s %s", conn.label(), id, state)

	// Report the terminal result immediately instead of waiting
	// for the next cadence heartbeat. Serialise with this
	// connection's regular heartbeat on opMu (the run that
	// accepted the directive may still hold it): waiting here
	// blocks nothing else — the result is already persisted and
	// the slot freed — and the panel reliably sees
	// running -> terminal instead of only the terminal state on
	// the next cadence.
	conn.opMu.Lock()
	defer conn.opMu.Unlock()
	a.mu.Lock()
	cred := conn.cred
	a.mu.Unlock()
	a.reportBenchmarkNow(context.Background(), conn, cred)
}

// reportBenchmarkNow sends one immediate heartbeat carrying the
// current benchmark_result. Best effort: the stored state is
// reported by every later heartbeat either way, and the directive
// in the answer is deliberately not processed again (dedupe by
// id).
func (a *Agent) reportBenchmarkNow(ctx context.Context, conn *panelConnection, cred *Credential) {
	if cred == nil || conn.client == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, nextCursor, advanceCursor :=
		a.buildHeartbeatRequestPending(conn, cred)
	if _, err := conn.client.Heartbeat(rctx, cred, req); err != nil {
		log.Printf("[Node] panel %s: reporting benchmark result failed (will report on next heartbeat): %v", conn.label(), err)
	} else {
		// Round 71: consume the usage window only on success.
		a.commitUsageCursor(conn, nextCursor, advanceCursor)
	}
}

// benchmarkUpstreamsFor collects the effective upstreams of the
// current config for THIS connection: each of its tenants' own
// list when the panel set one, the instance default otherwise.
// Another connection's tenants never contribute. The result is
// normalised host:port, de-duplicated and capped at the contract
// maximum.
func (a *Agent) benchmarkUpstreamsFor(conn *panelConnection) []string {
	a.mu.Lock()
	var tenants []*tenantRuntime
	for _, key := range conn.tenantKeys {
		if tenant, ok := a.tenants[key]; ok {
			tenants = append(tenants, tenant)
		}
	}
	a.mu.Unlock()

	var raw []string
	if len(tenants) == 0 {
		if a.cfg != nil {
			raw = append(raw, a.cfg.Upstreams...)
		}
	}
	for _, tenant := range tenants {
		if own := tenant.remoteSnapshot().Upstreams; len(own) > 0 {
			raw = append(raw, own...)
		} else if a.cfg != nil {
			raw = append(raw, a.cfg.Upstreams...)
		}
	}
	out := make([]string, 0, len(raw))
	seen := map[string]bool{}
	for _, entry := range raw {
		addr, ok := normalizeBenchmarkUpstream(entry)
		if !ok || seen[addr] {
			continue
		}
		seen[addr] = true
		out = append(out, addr)
		if len(out) >= maxBenchmarkUpstreams {
			break
		}
	}
	return out
}

// normalizeBenchmarkUpstream accepts "1.1.1.1", "1.1.1.1:53" and
// "[2606:4700:4700::1111]:53" shapes from the config and returns
// the dialable host:port. Anything else is skipped, never probed.
func normalizeBenchmarkUpstream(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t/\\") {
		return "", false
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		host, port = strings.Trim(raw, "[]"), "53"
	}
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	if host == "" {
		return "", false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n <= 0 || n > 65535 {
		return "", false
	}
	if net.ParseIP(host) == nil {
		// A hostname upstream from the instance config is the
		// operator's own choice; keep it to plausible DNS names.
		if len(host) > 253 || strings.Contains(host, "..") {
			return "", false
		}
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if label == "" || len(label) > 63 {
				return "", false
			}
			for i := 0; i < len(label); i++ {
				c := label[i]
				if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
					c >= '0' && c <= '9' || c == '-' || c == '_') {
					return "", false
				}
			}
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(n)), true
}

// benchmarkAddress is the reported form of a probed upstream: the
// bare address on the standard port (the contract's "1.1.1.1"
// shape), host:port when a nonstandard port was really probed.
func benchmarkAddress(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "53" {
		if err == nil {
			return host
		}
		return addr
	}
	return addr
}

// benchmarkUpstreams probes every upstream with benchmarkSamples
// sequential samples, at most benchmarkConcurrency upstreams at
// once. Results are sorted fastest-first, unanswered last.
func benchmarkUpstreams(ctx context.Context, upstreams []string, probe func(context.Context, string) (time.Duration, bool)) []BenchmarkUpstreamResult {
	results := make([]BenchmarkUpstreamResult, len(upstreams))
	sem := make(chan struct{}, benchmarkConcurrency)
	var wg sync.WaitGroup
	for i, addr := range upstreams {
		wg.Add(1)
		go func(i int, addr string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				results[i] = BenchmarkUpstreamResult{
					Address: benchmarkAddress(addr),
					Errors:  benchmarkSamples,
				}
				return
			}
			var latencies []float64
			hits, errors := 0, 0
			for s := 0; s < benchmarkSamples; s++ {
				dur, ok := probe(ctx, addr)
				if ok {
					hits++
					latencies = append(latencies,
						float64(dur)/float64(time.Millisecond))
				} else {
					errors++
				}
			}
			results[i] = BenchmarkUpstreamResult{
				Address:   benchmarkAddress(addr),
				LatencyMs: medianMs(latencies),
				Hits:      hits,
				Errors:    errors,
			}
		}(i, addr)
	}
	wg.Wait()
	sort.SliceStable(results, func(i, j int) bool {
		if (results[i].Hits > 0) != (results[j].Hits > 0) {
			return results[i].Hits > 0
		}
		if results[i].LatencyMs != results[j].LatencyMs {
			return results[i].LatencyMs < results[j].LatencyMs
		}
		return results[i].Address < results[j].Address
	})
	return results
}

// medianMs is the median of the successful samples in
// milliseconds, rounded to 0.1ms; 0 when there were none.
func medianMs(samples []float64) float64 {
	if len(samples) == 0 {
		return 0
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	mid := len(sorted) / 2
	median := sorted[mid]
	if len(sorted)%2 == 0 {
		median = (sorted[mid-1] + sorted[mid]) / 2
	}
	return math.Round(median*10) / 10
}

// probeUpstreamDNS sends one real DNS query to one upstream and
// reports the round-trip time. Only an answer to the question
// asked, with a usable rcode, counts as a hit — an instantly
// refusing or mismatched resolver is an error, not the fastest
// upstream (the same rule the serving pool benchmarks by).
func probeUpstreamDNS(ctx context.Context, addr string) (time.Duration, bool) {
	msg := new(dns.Msg)
	msg.SetQuestion("cloudflare.com.", dns.TypeA)
	client := &dns.Client{Net: "udp", Timeout: benchmarkQueryTimeout}
	qctx, cancel := context.WithTimeout(ctx, benchmarkQueryTimeout)
	defer cancel()
	start := time.Now()
	resp, _, err := client.ExchangeContext(qctx, msg, addr)
	dur := time.Since(start)
	if err != nil || resp == nil || resp.Truncated {
		return dur, false
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return dur, false
	}
	if len(resp.Question) != 1 {
		return dur, false
	}
	answered := resp.Question[0]
	if answered.Qtype != dns.TypeA || answered.Qclass != dns.ClassINET ||
		!strings.EqualFold(answered.Name, "cloudflare.com.") {
		return dur, false
	}
	return dur, true
}
