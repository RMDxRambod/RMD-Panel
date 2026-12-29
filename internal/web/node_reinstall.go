package web

import (
	"crypto/rand"
	"fmt"
	"log"
	"strconv"
	"strings"

	"whiteprivatedns/internal/database"
)

// Panel-requested node reinstall (نصب مجدد نود از داخل پنل).
//
// The owner of a node — the master admin, or the reseller who owns
// that gateway — presses «نصب مجدد نود» in node management and
// chooses the current token or a fresh one. The request is stored
// on the gateway with a unique id and an expiry, delivered to that
// node (and only that node) in its next heartbeat response, and
// the node reports the outcome back in its heartbeat requests:
//
//	panel -> node (heartbeat response):
//	  "reinstall": {"id":"<uuid>","new_token":true|false,
//	                "requested_at":<unix>,"expires_at":<unix>}
//	node -> panel (heartbeat request):
//	  "reinstall_status": {"id":"<same id>",
//	                       "state":"running|succeeded|failed|rolled_back",
//	                       "message":"<short Persian>","updated_at":<unix>}
//
// Honesty rules: until the node itself reports, the state is
// pending (در انتظار) and then running (در حال نصب مجدد) — never
// success. A pending request past its expiry reads expired, and a
// running request with no report for reinstallRunningDeadline
// reads unknown (نامشخص); both may be replaced by a fresh request.
// A second request while one is genuinely in flight is refused,
// not queued silently. The internal default node has no reinstall
// button or action at all.
//
// Round 48 (offline node): a pending request is a BOUNDED
// queue. It may wait for an offline node for up to
// reinstallQueueTTLSeconds from the request; the execution
// window the node sees (expires_at in the directive) starts
// at first DELIVERY in a heartbeat, not at request time, so
// a node returning hours later does not receive an already
// expired (or nearly expired) directive, and a request the
// node never picks up within the queue bound expires
// honestly instead of firing days later. Before this, the
// 30-minute window ran from the request and an offline node
// simply lost the reinstall.

const (
	// reinstallQueueTTLSeconds bounds how long a pending
	// request may wait in queue for an offline node to come
	// back and pick it up (round 48). Past it the request
	// reads expired and is never delivered.
	reinstallQueueTTLSeconds = 24 * 60 * 60
	// reinstallRequestTTLSeconds is the execution window
	// from first delivery: the directive's expires_at is
	// delivery + this, and the node must start within it.
	reinstallRequestTTLSeconds = 30 * 60
	// reinstallRunningDeadlineSeconds bounds a running reinstall
	// with no terminal report (installer download + health checks
	// on a slow link included) before it reads unknown.
	reinstallRunningDeadlineSeconds = 45 * 60
)

// reinstallView is the frontend contract on every gateway object:
// "can_reinstall" says whether the button may be shown at all
// (false for the internal default node and for a node that has not
// joined/been approved yet), "reinstall" is null until the first
// request and then carries the latest request and its honest
// state: pending|running|succeeded|failed|rolled_back|expired|
// unknown, with a short Persian message for display.
type reinstallView struct {
	ID          string `json:"id"`
	NewToken    bool   `json:"new_token"`
	RequestedAt int64  `json:"requested_at"`
	ExpiresAt   int64  `json:"expires_at"`
	State       string `json:"state"`
	Message     string `json:"message"`
	UpdatedAt   int64  `json:"updated_at"`
}

// reinstallDerivedState resolves the stored state against the
// clock: expiry/unknown are read-time verdicts, never written over
// a state the node actually reported.
func reinstallDerivedState(g *database.Gateway, now int64) string {
	switch g.ReinstallState {
	case "pending":
		if g.ReinstallExpiresAt > 0 && now > g.ReinstallExpiresAt {
			return "expired"
		}
		return "pending"
	case "running":
		if g.ReinstallUpdatedAt > 0 &&
			now-g.ReinstallUpdatedAt > reinstallRunningDeadlineSeconds {
			return "unknown"
		}
		return "running"
	default:
		return g.ReinstallState
	}
}

func reinstallMessageFor(g *database.Gateway, state string) string {
	switch state {
	case "pending":
		if g.ReinstallUpdatedAt <= g.ReinstallRequestedAt {
			return "در صف است و هنوز به نود نرسیده؛ اگر نود آفلاین باشد حداکثر ۲۴ ساعت نگه داشته می‌شود و مهلت اجرا از لحظهٔ تحویل در heartbeat شروع می‌شود. هنوز شروع نشده است."
		}
		return "درخواست به نود تحویل شد و در انتظار شروع نصب مجدد است؛ هنوز گزارش شروع نیامده است."
	case "running":
		if g.ReinstallMessage != "" {
			return g.ReinstallMessage
		}
		return "نصب مجدد روی سرور نود در حال انجام است."
	case "expired":
		return "مهلت این درخواست گذشت و نود آن را شروع نکرد؛ نتیجه‌ای ثبت نشد. می‌توانید دوباره درخواست بدهید."
	case "unknown":
		return "از نود گزارش پایانی نصب مجدد نیامد و نتیجه نامشخص است؛ وضعیت نود را بررسی کنید و در صورت نیاز دوباره درخواست بدهید."
	default:
		return g.ReinstallMessage
	}
}

// canReinstallGateway: only a real, joined, approved external node
// can be reinstalled from the panel. The internal default node
// runs inside this panel process — it has no button and no action.
func canReinstallGateway(g *database.Gateway) bool {
	// Round 17: a disabled gateway offers no reinstall either —
	// reinstalling/rotating a node the owner switched off must
	// not resurrect service behind the disable.
	return g != nil && !isInternalGateway(g) && g.Enabled &&
		g.ApprovalStatus == database.GatewayApproved &&
		g.CredentialHash != ""
}

func reinstallViewFor(g *database.Gateway, now int64) *reinstallView {
	if g == nil || g.ReinstallID == "" {
		return nil
	}
	state := reinstallDerivedState(g, now)
	return &reinstallView{
		ID:          g.ReinstallID,
		NewToken:    g.ReinstallNewToken,
		RequestedAt: g.ReinstallRequestedAt,
		ExpiresAt:   g.ReinstallExpiresAt,
		State:       state,
		Message:     reinstallMessageFor(g, state),
		UpdatedAt:   g.ReinstallUpdatedAt,
	}
}

// reinstallActive reports whether a request is genuinely in flight
// (a duplicate must be refused, not queued over it).
func reinstallActive(g *database.Gateway, now int64) bool {
	switch reinstallDerivedState(g, now) {
	case "pending", "running":
		return true
	}
	return false
}

func newReinstallID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand failure must not mint a guessable id; the
		// caller treats "" as an internal error.
		return ""
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // variant 10
	return fmt.Sprintf("%x-%x-%x-%x-%x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// requestGatewayReinstall stores a fresh reinstall request on the
// gateway. Caller holds gatewayMu and has authorised ownership
// (admin, or the owning reseller — the routes enforce that).
func (ws *WebServer) requestGatewayReinstall(g *database.Gateway, newToken bool, now int64) error {
	if isInternalGateway(g) {
		return fmt.Errorf("نود پیش‌فرض داخلی روی همین سرور پنل اجرا می‌شود و نصب مجدد ندارد؛ برای آن دکمه یا عملیات نصب مجدد وجود ندارد")
	}
	if g.ApprovalStatus != database.GatewayApproved || g.CredentialHash == "" {
		return fmt.Errorf("نصب مجدد فقط برای نودی است که وصل و در پنل تأیید شده باشد؛ این نود هنوز تأیید نشده است و چیزی تغییر نکرد")
	}
	if !g.Enabled {
		return fmt.Errorf("این نود غیرفعال است؛ اول آن را فعال کنید، بعد نصب مجدد بخواهید. چیزی تغییر نکرد")
	}
	if reinstallActive(g, now) {
		return fmt.Errorf("نصب مجدد این نود همین حالا در حال انجام است؛ درخواست تازه‌ای ثبت نشد. تا گزارش پایانی نود صبر کنید")
	}
	id := newReinstallID()
	if id == "" {
		return internalOpErr(fmt.Errorf("reinstall id generation failed"))
	}
	g.ReinstallID = id
	g.ReinstallNewToken = newToken
	g.ReinstallRequestedAt = now
	// Queue deadline while undelivered; first delivery
	// re-stamps ExpiresAt to delivery + execution window
	// (stampReinstallDelivery). UpdatedAt == RequestedAt is
	// the not-yet-delivered marker.
	g.ReinstallExpiresAt = now + reinstallQueueTTLSeconds
	g.ReinstallState = "pending"
	g.ReinstallMessage = ""
	g.ReinstallUpdatedAt = now
	g.UpdatedAt = now
	return internalOpErr(ws.db.SaveGateway(*g))
}

// reinstallDirective is the heartbeat-response field for a request
// the node has not finished yet. It is re-delivered on every
// heartbeat until a terminal report lands: the node dedupes by id,
// so a lost response can never reinstall twice, and a node that
// only comes back after the expiry reports the honest failure
// itself. Terminal requests are never re-delivered.
func reinstallDirective(g *database.Gateway, now int64) map[string]any {
	if g == nil || g.ReinstallID == "" || !g.Enabled {
		// A gateway disabled after the request was stored does
		// not receive the directive until re-enabled (round 17).
		return nil
	}
	// Round 17: expiry is enforced panel-side too. An expired
	// pending request is never delivered (the old code re-sent it
	// forever and left expiry to the node); a running request is
	// already picked up, so its directive keeps riding until the
	// terminal report or the running deadline.
	if g.ReinstallState == "pending" && g.ReinstallExpiresAt > 0 &&
		now > g.ReinstallExpiresAt {
		return nil
	}
	switch g.ReinstallState {
	case "pending", "running":
		return map[string]any{
			"id":           g.ReinstallID,
			"new_token":    g.ReinstallNewToken,
			"requested_at": g.ReinstallRequestedAt,
			"expires_at":   g.ReinstallExpiresAt,
		}
	}
	return nil
}

// stampReinstallDelivery marks first delivery of a pending
// request (round 48): the execution window starts NOW, so
// ExpiresAt becomes now + reinstallRequestTTLSeconds and
// UpdatedAt moves past RequestedAt (the delivered marker).
// Returns true when it stamped. An already-delivered or
// expired-queue request is untouched, so re-delivery on
// later heartbeats never extends the window.
func stampReinstallDelivery(g *database.Gateway, now int64) bool {
	if g == nil || g.ReinstallID == "" || !g.Enabled ||
		g.ReinstallState != "pending" {
		return false
	}
	if g.ReinstallUpdatedAt > g.ReinstallRequestedAt {
		return false // already delivered; window already running
	}
	if g.ReinstallExpiresAt > 0 && now > g.ReinstallExpiresAt {
		return false // queue bound passed; never delivered
	}
	g.ReinstallExpiresAt = now + reinstallRequestTTLSeconds
	g.ReinstallUpdatedAt = now
	if g.ReinstallUpdatedAt <= g.ReinstallRequestedAt {
		// Delivered in the same second as requested: keep
		// the marker unambiguous for the next heartbeat.
		g.ReinstallUpdatedAt = g.ReinstallRequestedAt + 1
	}
	return true
}

// reinstallDirectiveForHeartbeat is the heartbeat call site:
// it stamps first delivery (persisted under gatewayMu, so
// the window start survives a panel restart and is never
// extended by re-delivery) and returns the directive. If
// the stamp cannot be persisted the directive is withheld
// this heartbeat rather than delivered with a window the
// panel would not honour on the node's report.
func (ws *WebServer) reinstallDirectiveForHeartbeat(gatewayID string, now int64) map[string]any {
	gatewayMu.Lock()
	defer gatewayMu.Unlock()
	g, err := ws.db.GetGateway(gatewayID)
	if err != nil || g == nil {
		return nil
	}
	if stampReinstallDelivery(g, now) {
		if err := ws.db.SaveGateway(*g); err != nil {
			log.Printf("[Node] reinstall delivery stamp for gateway %s was not saved: %v", gatewayID, err)
			return nil
		}
	}
	return reinstallDirective(g, now)
}

// nodeReinstallReport is the heartbeat-request field the node
// sends back. Only the exact current request id is believed, only
// forward transitions land, and the first terminal state wins — a
// stale or replayed report can never rewrite history.
type nodeReinstallReport struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	Message   string `json:"message"`
	UpdatedAt int64  `json:"updated_at"`
}

func sanitizeReinstallMessage(raw string) string {
	msg := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, raw)
	msg = strings.Join(strings.Fields(msg), " ")
	if runes := []rune(msg); len(runes) > 300 {
		msg = string(runes[:300])
	}
	return msg
}

// applyReinstallReport folds one node report into the gateway.
// Returns true when stored state changed. Caller holds gatewayMu
// (recordGatewayReportLocked) and saves on material change.
func applyReinstallReport(g *database.Gateway, rep *nodeReinstallReport, now int64) bool {
	if g == nil || rep == nil || rep.ID == "" || rep.ID != g.ReinstallID {
		return false
	}
	state := strings.ToLower(strings.TrimSpace(rep.State))
	switch state {
	case "running", "succeeded", "failed", "rolled_back":
	default:
		return false
	}
	// Forward only: pending -> running -> terminal. The first
	// terminal report is final.
	switch g.ReinstallState {
	case "pending":
		// Round 17: an expired pending request accepts no report
		// (expiry is panel-enforced, not node-trusted), and
		// "succeeded" must pass through running — a success claim
		// for a request the node never reported starting is not
		// believed. A fast failure/rollback may still skip the
		// running report.
		if g.ReinstallExpiresAt > 0 && now > g.ReinstallExpiresAt {
			return false
		}
		if state == "succeeded" {
			return false
		}
	case "running":
		if state == "running" {
			// Still running: every heartbeat report refreshes the
			// running deadline (round 17). The old code refreshed
			// only on a message change, so a live node reporting
			// the same running line read "unknown" after the
			// deadline. Identical reports inside a minute do not
			// force a save; the deadline is 45 minutes, so a
			// minute-granular refresh is plenty.
			msg := sanitizeReinstallMessage(rep.Message)
			if (msg == "" || msg == g.ReinstallMessage) &&
				now-g.ReinstallUpdatedAt < 60 {
				return false
			}
			if msg != "" {
				g.ReinstallMessage = msg
			}
			g.ReinstallUpdatedAt = now
			return true
		}
	default:
		return false // terminal (or none): history is not rewritten
	}
	g.ReinstallState = state
	if msg := sanitizeReinstallMessage(rep.Message); msg != "" {
		g.ReinstallMessage = msg
	} else {
		switch state {
		case "running":
			g.ReinstallMessage = "نصب مجدد روی سرور نود در حال انجام است."
		case "succeeded":
			g.ReinstallMessage = "نصب مجدد نود با موفقیت تمام شد."
		case "failed":
			g.ReinstallMessage = "نصب مجدد نود ناموفق بود."
		case "rolled_back":
			g.ReinstallMessage = "نصب مجدد ناموفق بود و نود به وضعیت قبلی برگشت."
		}
	}
	g.ReinstallUpdatedAt = now
	return true
}

// multiPanelUpdateBootstrapVersion is the first node release that
// accepts a panel-pushed update on a multi-panel gateway (round
// 21). Older shared nodes ignore the update directive, so the
// panel bootstraps them through the reinstall directive they DO
// accept: same token, official latest installer, every panel
// connection and tenant preserved, installer rollback.
const multiPanelUpdateBootstrapVersion = "1.0.71"

// firewallBootstrapVersion is the first node release whose
// installer/root helper opens TCP 853/8443 itself (round 24).
// A staged binary swap is applied by the OLD binary, so an
// older node can only gain the firewall-opening installer and
// helper through the same-token reinstall directive; the panel
// update button therefore bootstraps every older external node
// that way (identity, token, users and time preserved).
const firewallBootstrapVersion = "1.0.74"

func nodeVersionOlderThan(version, floor string) bool {
	parse := func(v string) ([3]int, bool) {
		var out [3]int
		parts := strings.Split(strings.TrimPrefix(strings.TrimSpace(v), "v"), ".")
		if len(parts) != 3 {
			return out, false
		}
		for i, part := range parts {
			n, err := strconv.Atoi(part)
			if err != nil || n < 0 {
				return out, false
			}
			out[i] = n
		}
		return out, true
	}
	got, okGot := parse(version)
	want, okWant := parse(floor)
	if !okGot || !okWant {
		return false
	}
	for i := 0; i < 3; i++ {
		if got[i] != want[i] {
			return got[i] < want[i]
		}
	}
	return false
}

// needsMultiPanelUpdateBootstrap reports whether an update request
// for this gateway must ride the reinstall directive instead of
// the update directive: a shared gateway whose binary predates
// multi-panel panel updates, or one that already told us it
// ignored the update as operator-managed.
func needsMultiPanelUpdateBootstrap(g *database.Gateway) bool {
	if g == nil || isInternalGateway(g) {
		return false
	}
	if strings.Contains(g.UpdateStatus, "operator-managed") {
		return true
	}
	if nodeVersionOlderThan(g.Version, firewallBootstrapVersion) {
		return true
	}
	return g.TransportShared &&
		nodeVersionOlderThan(g.Version, multiPanelUpdateBootstrapVersion)
}
