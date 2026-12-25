package web

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"whiteprivatedns/internal/database"
)

// Panel-requested upstream benchmark (بنچمارک آپ‌استریم از داخل پنل),
// server panel side — the host panel's contract and semantics
// mirrored exactly, so a node sees one behaviour from either
// panel:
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
// Honesty rules, same as the host: the pending window is ten
// minutes; until the node itself reports, the state is pending
// and then running — never a latency the panel invented. A
// pending request past its window reads expired (the node may be
// an older build without benchmark support and needs a node
// update), a running request with no report for the running
// deadline reads unknown; both may be replaced by a fresh
// request. An offline node gets no fake pending request — the
// directive rides the heartbeat, so the node must be connected
// now. A second request while one is in flight is refused. The
// internal default node has no benchmark button or action (its
// upstreams are the panel's own /api/benchmark).

const (
	// benchmarkRequestTTLSeconds bounds how long a stored request
	// may wait for the node to pick it up (host parity: 10m).
	benchmarkRequestTTLSeconds = 10 * 60
	// benchmarkRunningDeadlineSeconds bounds a running benchmark
	// with no terminal report before it reads unknown.
	benchmarkRunningDeadlineSeconds = 10 * 60
	// Contract cap on reported upstreams.
	maxBenchmarkUpstreams = 32
)

// benchmarkUpstreamView is one node-reported upstream row.
type benchmarkUpstreamView struct {
	Address   string  `json:"address"`
	LatencyMs float64 `json:"latency_ms"`
	Hits      int     `json:"hits"`
	Errors    int     `json:"errors"`
}

// benchmarkView is the frontend contract on every gateway object:
// "can_benchmark" says whether the button may be shown at all
// (false for the internal default node and for a node that has
// not joined/been approved yet), "benchmark" is null until the
// first request and then carries the latest request, its honest
// state (pending|running|succeeded|failed|expired|unknown), a
// short Persian message, and the upstream rows the node itself
// reported.
type benchmarkView struct {
	ID          string                  `json:"id"`
	RequestedAt int64                   `json:"requested_at"`
	ExpiresAt   int64                   `json:"expires_at"`
	State       string                  `json:"state"`
	Message     string                  `json:"message"`
	UpdatedAt   int64                   `json:"updated_at"`
	Upstreams   []benchmarkUpstreamView `json:"upstreams"`
}

// benchmarkDerivedState resolves the stored state against the
// clock: expiry/unknown are read-time verdicts, never written
// over a state the node actually reported.
func benchmarkDerivedState(g *database.Gateway, now int64) string {
	switch g.BenchmarkState {
	case "pending":
		if g.BenchmarkExpiresAt > 0 && now > g.BenchmarkExpiresAt {
			return "expired"
		}
		return "pending"
	case "running":
		updated := g.BenchmarkUpdatedAt
		if updated <= 0 {
			updated = g.BenchmarkRequestedAt
		}
		if updated > 0 && now-updated > benchmarkRunningDeadlineSeconds {
			return "unknown"
		}
		return "running"
	default:
		return g.BenchmarkState
	}
}

func benchmarkMessageFor(g *database.Gateway, state string) string {
	switch state {
	case "pending":
		return "در انتظار رسیدن درخواست به نود در heartbeat بعدی است؛ هنوز شروع نشده و تأخیری اندازه گرفته نشده است."
	case "running":
		if g.BenchmarkMessage != "" {
			return g.BenchmarkMessage
		}
		return "بنچمارک آپ‌استریم‌ها روی نود در حال انجام است."
	case "expired":
		return "نتیجه‌ای برنگشت — نود ممکن است نسخهٔ قدیمی بدون پشتیبانی بنچمارک باشد و نیازمند آپدیت نود است؛ تأخیری اندازه گرفته نشد. می‌توانید دوباره درخواست بدهید."
	case "unknown":
		return "نود وسط بنچمارک گزارش نداد و نتیجه‌ای تأیید نشد؛ وضعیت نود را بررسی کنید و در صورت نیاز دوباره درخواست بدهید."
	default:
		return g.BenchmarkMessage
	}
}

// canBenchmarkGateway: only a real, joined, approved external
// node can be benchmarked from the panel. The internal default
// node runs inside this panel process — no button, no action.
func canBenchmarkGateway(g *database.Gateway) bool {
	return g != nil && !isInternalGateway(g) && g.Enabled &&
		g.ApprovalStatus == database.GatewayApproved &&
		g.CredentialHash != ""
}

func benchmarkViewFor(g *database.Gateway, now int64) *benchmarkView {
	if g == nil || g.BenchmarkID == "" {
		return nil
	}
	state := benchmarkDerivedState(g, now)
	upstreams := []benchmarkUpstreamView{}
	if state == "succeeded" || state == "failed" {
		// Only a terminal report's rows are shown; a pending or
		// running request has no measured latencies yet.
		_ = json.Unmarshal([]byte(g.BenchmarkResultJSON), &upstreams)
		if upstreams == nil {
			upstreams = []benchmarkUpstreamView{}
		}
		if len(upstreams) > maxBenchmarkUpstreams {
			upstreams = upstreams[:maxBenchmarkUpstreams]
		}
	}
	return &benchmarkView{
		ID:          g.BenchmarkID,
		RequestedAt: g.BenchmarkRequestedAt,
		ExpiresAt:   g.BenchmarkExpiresAt,
		State:       state,
		Message:     benchmarkMessageFor(g, state),
		UpdatedAt:   g.BenchmarkUpdatedAt,
		Upstreams:   upstreams,
	}
}

// benchmarkActive reports whether a request is genuinely in
// flight (a duplicate must be refused, not queued over it).
func benchmarkActive(g *database.Gateway, now int64) bool {
	switch benchmarkDerivedState(g, now) {
	case "pending", "running":
		return true
	}
	return false
}

// requestGatewayBenchmark stores a fresh benchmark request on
// the gateway. Caller holds gatewayMu and has authorised
// ownership (admin, or the owning reseller — the routes enforce
// that).
func (ws *WebServer) requestGatewayBenchmark(g *database.Gateway, now int64) error {
	if isInternalGateway(g) {
		return fmt.Errorf("نود پیش‌فرض داخلی روی همین سرور پنل اجرا می‌شود و بنچمارک نود ندارد؛ برای آن دکمه یا عملیات بنچمارک آپ‌استریم وجود ندارد")
	}
	if !g.Enabled {
		return fmt.Errorf("این نود غیرفعال است؛ اول فعالش کنید، بعد بنچمارک بخواهید. چیزی تغییر نکرد")
	}
	if g.ApprovalStatus != database.GatewayApproved || g.CredentialHash == "" {
		return fmt.Errorf("این نود هنوز تأیید/وصل نشده است و بنچمارک به آن نمی‌رسد؛ چیزی تغییر نکرد")
	}
	if g.LastHeartbeatAt <= 0 || now-g.LastHeartbeatAt > nodeOnlineWindowSeconds {
		// No fake pending: the directive rides the heartbeat, so
		// an offline node would only expire it (host parity).
		return fmt.Errorf("این نود آفلاین است (اتصال خودکار تازه ندارد) و بنچمارکی ثبت نشد؛ وقتی وصل شد دوباره تلاش کنید")
	}
	if benchmarkActive(g, now) {
		return fmt.Errorf("بنچمارک این نود از قبل در انتظار/در حال انجام است و دومی ثبت نشد؛ تا گزارش نود صبر کنید")
	}
	id := newReinstallID() // same uuid minting as reinstall
	if id == "" {
		return internalOpErr(fmt.Errorf("benchmark id generation failed"))
	}
	g.BenchmarkID = id
	g.BenchmarkRequestedAt = now
	g.BenchmarkExpiresAt = now + benchmarkRequestTTLSeconds
	g.BenchmarkState = "pending"
	g.BenchmarkMessage = ""
	g.BenchmarkUpdatedAt = 0
	g.BenchmarkResultJSON = ""
	g.UpdatedAt = now
	return internalOpErr(ws.db.SaveGateway(*g))
}

// benchmarkDirective is the heartbeat-response field for a
// request the node has not finished yet. It is re-delivered on
// every heartbeat until a terminal report lands: the node
// dedupes by id, so a lost response can never run it twice. An
// expired pending request is never delivered, and a gateway
// disabled after the request was stored does not receive it
// until re-enabled.
func benchmarkDirective(g *database.Gateway, now int64) map[string]any {
	if g == nil || g.BenchmarkID == "" || !g.Enabled {
		return nil
	}
	if g.BenchmarkState == "pending" && g.BenchmarkExpiresAt > 0 &&
		now > g.BenchmarkExpiresAt {
		return nil
	}
	switch g.BenchmarkState {
	case "pending", "running":
		return map[string]any{
			"id":           g.BenchmarkID,
			"requested_at": g.BenchmarkRequestedAt,
			"expires_at":   g.BenchmarkExpiresAt,
		}
	}
	return nil
}

// nodeBenchmarkReport is the heartbeat-request field the node
// sends back. Only the exact current request id is believed,
// only forward transitions land, and the first terminal state
// wins — a stale or replayed report can never rewrite history.
type nodeBenchmarkReport struct {
	ID        string                  `json:"id"`
	State     string                  `json:"state"`
	Message   string                  `json:"message"`
	UpdatedAt int64                   `json:"updated_at"`
	Upstreams []benchmarkUpstreamView `json:"upstreams"`
}

// applyBenchmarkReport folds one node report into the gateway.
// Returns true when stored state changed. Caller holds gatewayMu
// (recordGatewayReportLocked) and saves on material change. A
// malformed report is ignored whole — it never poisons the rest
// of the heartbeat (usage, health) the way a rejected heartbeat
// would.
func applyBenchmarkReport(g *database.Gateway, rep *nodeBenchmarkReport, now int64) bool {
	if g == nil || rep == nil || rep.ID == "" || rep.ID != g.BenchmarkID {
		return false
	}
	state := strings.ToLower(strings.TrimSpace(rep.State))
	switch state {
	case "running", "succeeded", "failed":
	default:
		return false
	}
	switch g.BenchmarkState {
	case "pending":
		// An expired pending request accepts no report: expiry
		// is panel-enforced, not node-trusted. A terminal report
		// may skip running (the running heartbeat was lost).
		if g.BenchmarkExpiresAt > 0 && now > g.BenchmarkExpiresAt {
			return false
		}
	case "running":
		// Forward only; a repeated running report refreshes the
		// running deadline.
	default:
		return false // terminal (or none): history is not rewritten
	}
	if len(rep.Upstreams) > maxBenchmarkUpstreams {
		return false
	}
	upstreams := make([]benchmarkUpstreamView, 0, len(rep.Upstreams))
	for _, item := range rep.Upstreams {
		address := strings.TrimSpace(item.Address)
		if address == "" || len(address) > 255 ||
			math.IsNaN(item.LatencyMs) || math.IsInf(item.LatencyMs, 0) ||
			item.LatencyMs < 0 || item.LatencyMs > 600000 ||
			item.Hits < 0 || item.Hits > 1000000 ||
			item.Errors < 0 || item.Errors > 1000000 {
			return false
		}
		upstreams = append(upstreams, benchmarkUpstreamView{
			Address:   address,
			LatencyMs: item.LatencyMs,
			Hits:      item.Hits,
			Errors:    item.Errors,
		})
	}
	// The node's stamp is believed only inside
	// [requested_at, now+skew]; anything else reads as now, and
	// a report older than the stored one never regresses it.
	updatedAt := rep.UpdatedAt
	if updatedAt < g.BenchmarkRequestedAt || updatedAt > now+300 {
		updatedAt = now
	}
	if g.BenchmarkUpdatedAt > updatedAt {
		return false
	}
	if state == "running" && g.BenchmarkState == "running" &&
		updatedAt == g.BenchmarkUpdatedAt &&
		sanitizeReinstallMessage(rep.Message) == g.BenchmarkMessage {
		return false // identical repeat: nothing material
	}
	g.BenchmarkState = state
	if msg := sanitizeReinstallMessage(rep.Message); msg != "" {
		g.BenchmarkMessage = msg
	} else {
		switch state {
		case "running":
			g.BenchmarkMessage = "بنچمارک آپ‌استریم‌ها روی نود در حال انجام است."
		case "succeeded":
			g.BenchmarkMessage = "بنچمارک آپ‌استریم‌ها انجام شد."
		case "failed":
			g.BenchmarkMessage = "بنچمارک آپ‌استریم‌ها ناموفق بود."
		}
	}
	g.BenchmarkUpdatedAt = updatedAt
	if raw, err := json.Marshal(upstreams); err == nil {
		g.BenchmarkResultJSON = string(raw)
	}
	return true
}
