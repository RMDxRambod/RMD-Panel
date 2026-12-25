package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 6 broadcast queue/worker. A broadcast used to send
// serially inside the admin's request, under salesBotMu: a few
// thousand recipients meant minutes of Telegram latency with every
// bot update queued behind the lock. Now the durable
// BroadcastQueue in the state blob is the primary queue: handlers
// only enqueue (per recipient, with the rendered text), and one
// worker claims batches under the lock (lease via NextAt), sends
// OUTSIDE the lock rate-limited, and settles results under the
// lock. Delivery is at-least-once: a crash mid-batch can repeat
// the claimed batch after its lease expires, which is the right
// side to err on for an announcement.
//
// Buyer-facing server status (menu:servers) also lives here: name
// plus online/offline only — no node/gateway ids, domains, IPs,
// heartbeat ages or ping.

const (
	broadcastQueueCap = 5000
	// Round 10: the batch was 25 sends from ONE scope at a time,
	// each with telegramCall's 15s timeout — one slow scope (or
	// one slow Telegram route for its bot) head-of-line blocked
	// every other scope's broadcast for up to ~6 minutes. Now a
	// batch is 5 per scope and up to broadcastParallelScopes
	// scopes drain concurrently (different bots, so the
	// per-bot rate limit below still holds per scope), with a
	// shorter per-send deadline.
	broadcastBatchSize      = 5
	broadcastParallelScopes = 4
	broadcastSendTimeout    = 10 * time.Second
	broadcastLeaseSecs      = 180
	broadcastMaxAttempts    = 5
	// ~20 messages/second: under Telegram's ~30/s bulk ceiling.
	broadcastSendInterval = 50 * time.Millisecond
)

func newBroadcastID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// enqueueBroadcast adds one recipient to the durable queue.
// Returns false when the queue cap is hit (the caller reports the
// drop instead of silently losing the tail of a big broadcast).
func (rt *salesBotRuntime) enqueueBroadcast(chatID int64, text string) bool {
	if len(rt.state.BroadcastQueue) >= broadcastQueueCap {
		return false
	}
	rt.state.BroadcastQueue = append(rt.state.BroadcastQueue, salesBroadcastRetry{
		ID: newBroadcastID(), ChatID: chatID, Text: text, Attempts: 0, NextAt: rt.now,
	})
	return true
}

// registerBroadcastScope marks a scope as having (or possibly
// having) queued broadcasts and wakes the worker. Safe to call
// with or without salesBotMu held.
func (ws *WebServer) registerBroadcastScope(scope string) {
	ws.broadcastMu.Lock()
	if ws.broadcastScopes == nil {
		ws.broadcastScopes = map[string]bool{}
	}
	ws.broadcastScopes[scope] = true
	// Round 11: a fresh registration is due now and resets the
	// empty-probe miss counter.
	if ws.broadcastNextDue == nil {
		ws.broadcastNextDue = map[string]int64{}
	}
	if ws.broadcastEmpty == nil {
		ws.broadcastEmpty = map[string]int{}
	}
	ws.broadcastNextDue[scope] = 0
	delete(ws.broadcastEmpty, scope)
	// Round 12: every registration is a new generation. A drain
	// that started before it carries the old generation, so its
	// unregister/next-due/empty-probe bookkeeping cannot delete
	// or postpone this fresh registration (the race that stranded
	// a just-enqueued broadcast until discovery).
	if ws.broadcastGen == nil {
		ws.broadcastGen = map[string]uint64{}
	}
	ws.broadcastGen[scope]++
	if ws.broadcastWake == nil {
		ws.broadcastWake = make(chan struct{}, 1)
	}
	wake := ws.broadcastWake
	ws.broadcastMu.Unlock()
	ws.broadcastWorkerOnce.Do(func() { go ws.broadcastWorkerLoop() })
	select {
	case wake <- struct{}{}:
	default:
	}
	// The enqueue usually lands in the caller's in-memory state
	// first and is saved at the end of that request; re-wake a few
	// times so the worker claims it promptly after the save
	// instead of waiting for the 10s ticker.
	go func() {
		for _, d := range []time.Duration{300 * time.Millisecond, time.Second, 3 * time.Second} {
			time.Sleep(d)
			select {
			case wake <- struct{}{}:
			default:
			}
		}
	}()
}

// unregisterBroadcastScope drops a drained scope (round 11):
// scopes used to stay registered forever, so the worker loaded
// every historical scope's whole state blob every 10 seconds.
func (ws *WebServer) unregisterBroadcastScope(scope string) {
	ws.unregisterBroadcastScopeGen(scope, ws.broadcastScopeGen(scope))
}

func (ws *WebServer) broadcastScopeGen(scope string) uint64 {
	ws.broadcastMu.Lock()
	defer ws.broadcastMu.Unlock()
	return ws.broadcastGen[scope]
}

func (ws *WebServer) unregisterBroadcastScopeGen(scope string, gen uint64) {
	ws.broadcastMu.Lock()
	if ws.broadcastGen[scope] == gen {
		delete(ws.broadcastScopes, scope)
		delete(ws.broadcastNextDue, scope)
		delete(ws.broadcastEmpty, scope)
	}
	ws.broadcastMu.Unlock()
}

// broadcastScopeDueAt records when a scope next has due work;
// the worker skips it (no blob load) until then.
func (ws *WebServer) broadcastScopeDueAt(scope string, nextAt int64) {
	ws.broadcastScopeDueAtGen(scope, nextAt, ws.broadcastScopeGen(scope))
}

func (ws *WebServer) broadcastScopeDueAtGen(scope string, nextAt int64, gen uint64) {
	ws.broadcastMu.Lock()
	if ws.broadcastNextDue == nil {
		ws.broadcastNextDue = map[string]int64{}
	}
	if ws.broadcastScopes[scope] && ws.broadcastGen[scope] == gen {
		ws.broadcastNextDue[scope] = nextAt
	}
	ws.broadcastMu.Unlock()
}

// broadcastScopeEmptyProbe counts an empty-queue probe. The
// enqueue often lands in memory before its save, so a scope is
// only unregistered after several empty probes spanning the
// re-wake window; discovery re-registers it if work appears.
func (ws *WebServer) broadcastScopeEmptyProbe(scope string, now int64) {
	ws.broadcastScopeEmptyProbeGen(scope, now, ws.broadcastScopeGen(scope))
}

func (ws *WebServer) broadcastScopeEmptyProbeGen(scope string, now int64, gen uint64) {
	ws.broadcastMu.Lock()
	if ws.broadcastGen[scope] != gen {
		ws.broadcastMu.Unlock()
		return // a fresh registration superseded this probe
	}
	if ws.broadcastEmpty == nil {
		ws.broadcastEmpty = map[string]int{}
	}
	ws.broadcastEmpty[scope]++
	misses := ws.broadcastEmpty[scope]
	ws.broadcastMu.Unlock()
	if misses >= 5 {
		ws.unregisterBroadcastScopeGen(scope, gen)
		return
	}
	ws.broadcastScopeDueAtGen(scope, now+2, gen)
}

func (ws *WebServer) broadcastWorkerLoop() {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	discovery := 0
	for {
		ws.broadcastMu.Lock()
		wake := ws.broadcastWake
		ws.broadcastMu.Unlock()
		select {
		case <-wake:
		case <-ticker.C:
		}
		discovery++
		if discovery%30 == 1 {
			// Restart discovery: reseller scopes with a pending
			// queue from before the restart register themselves.
			ws.discoverBroadcastScopes()
		}
		for ws.drainBroadcastRound() {
		}
	}
}

// discoverBroadcastScopes registers reseller scopes whose stored
// queue is non-empty. Runs every ~5 minutes from the worker.
// Round 9: it used to load (decrypt + unmarshal) every reseller's
// whole state blob under salesBotMu, stalling every bot update
// behind the sweep. The probe below reads only the queue field
// and runs without the lock — a stale read merely registers a
// scope whose drain then finds an empty queue.
func (ws *WebServer) discoverBroadcastScopes() {
	if ws.db == nil {
		return
	}
	resellers, err := ws.db.ListResellers()
	if err != nil {
		return
	}
	var found []string
	for i := range resellers {
		var probe struct {
			BroadcastQueue []salesBroadcastRetry `json:"broadcast_queue,omitempty"`
		}
		if err := ws.db.GetSetting(salesBotStateKey(resellers[i].ID), &probe); err != nil {
			continue
		}
		if len(probe.BroadcastQueue) > 0 {
			found = append(found, resellers[i].ID)
		}
	}
	for _, scope := range found {
		ws.registerBroadcastScope(scope)
	}
}

// drainOneBroadcastBatch claims and sends one batch from any
// registered scope; returns true when a batch was claimed (the
// loop immediately looks for more).
// rotateScopes returns scopes starting at cursor (wrapping), so
// consecutive drains start at different scopes (round 9).
func rotateScopes(scopes []string, cursor int) []string {
	if len(scopes) == 0 {
		return scopes
	}
	start := ((cursor % len(scopes)) + len(scopes)) % len(scopes)
	out := make([]string, 0, len(scopes))
	out = append(out, scopes[start:]...)
	out = append(out, scopes[:start]...)
	return out
}

// drainBroadcastRound drains one small batch from each of up to
// broadcastParallelScopes scopes concurrently (round 10), so a
// slow scope delays only its own batch. Scopes are taken in
// round-robin order (rotateScopes + cursor) so no scope starves
// when more scopes than the parallel cap have queued work.
// Returns true when any batch was claimed.
func (ws *WebServer) drainBroadcastRound() bool {
	now := time.Now().Unix()
	ws.broadcastMu.Lock()
	scopes := make([]string, 0, len(ws.broadcastScopes))
	for scope := range ws.broadcastScopes {
		// Round 11: skip scopes with no due work and scopes a
		// concurrent round is already draining — no blob load
		// for either.
		if ws.broadcastInFlight[scope] {
			continue
		}
		if due := ws.broadcastNextDue[scope]; due > now {
			continue
		}
		scopes = append(scopes, scope)
	}
	cursor := ws.broadcastCursor
	ws.broadcastMu.Unlock()
	if len(scopes) == 0 {
		return false
	}
	sort.Strings(scopes)
	ordered := rotateScopes(scopes, cursor)
	if len(ordered) > broadcastParallelScopes {
		ordered = ordered[:broadcastParallelScopes]
	}
	// Advance the cursor past this round's window regardless of
	// which scopes actually had due work.
	ws.broadcastMu.Lock()
	ws.broadcastCursor = (cursor + len(ordered)) % len(scopes)
	ws.broadcastMu.Unlock()
	var wg sync.WaitGroup
	var mu sync.Mutex
	claimed := false
	for _, scope := range ordered {
		wg.Add(1)
		go func(scope string) {
			defer wg.Done()
			if ws.drainBroadcastScopeBatch(scope) {
				mu.Lock()
				claimed = true
				mu.Unlock()
			}
		}(scope)
	}
	wg.Wait()
	return claimed
}

// drainOneBroadcastBatch is kept for callers/tests that drain a
// single batch; it now drains one parallel round.
func (ws *WebServer) drainOneBroadcastBatch() bool {
	return ws.drainBroadcastRound()
}

// broadcastScopeBot loads the scope's CURRENT bot settings and
// whether broadcasts may send right now (round 14): master needs
// an enabled bot with a token; a reseller scope needs the tenant
// to exist and be enabled with its bot on. Disabling the bot or
// the reseller stops the drain instead of the queue sending on
// regardless (the old worker only checked for a token).
func (ws *WebServer) broadcastScopeBot(scope string) (salesBotSettings, bool, bool) {
	if scope == "" {
		bot := ws.loadMasterSalesBot()
		return bot, bot.Enabled && strings.TrimSpace(bot.Token) != "", true
	}
	r, err := ws.db.GetReseller(scope)
	if err != nil || r == nil {
		return salesBotSettings{}, false, false
	}
	bot := ws.resellerBotSettings(r)
	return bot, bot.Enabled && strings.TrimSpace(bot.Token) != "", true
}

func (ws *WebServer) drainBroadcastScopeBatch(scope string) bool {
	now := time.Now().Unix()
	// Round 12: bookkeeping below is generation-scoped, so a
	// registration landing mid-drain is never unregistered or
	// postponed by this drain's stale verdict.
	gen := ws.broadcastScopeGen(scope)
	// Round 11 in-flight guard replaces the persisted lease as
	// the double-claim protection inside this process: the claim
	// no longer rewrites the whole state blob just to stamp
	// NextAt (delivery was already at-least-once across a crash).
	ws.broadcastMu.Lock()
	if ws.broadcastInFlight == nil {
		ws.broadcastInFlight = map[string]bool{}
	}
	if ws.broadcastInFlight[scope] {
		ws.broadcastMu.Unlock()
		return false
	}
	ws.broadcastInFlight[scope] = true
	ws.broadcastMu.Unlock()
	defer func() {
		ws.broadcastMu.Lock()
		delete(ws.broadcastInFlight, scope)
		ws.broadcastMu.Unlock()
	}()

	// Round 14: a disabled bot/reseller claims nothing. The queue
	// stays put (postponed, still registered) so re-enabling
	// resumes it; a deleted tenant unregisters.
	if ws.db != nil {
		if _, active, exists := ws.broadcastScopeBot(scope); !exists {
			ws.unregisterBroadcastScopeGen(scope, gen)
			return false
		} else if !active {
			ws.broadcastScopeDueAtGen(scope, now+60, gen)
			return false
		}
	}

	// Claim from a queue-only probe (round 11): the old claim
	// loaded the whole state (users/orders/...) under salesBotMu
	// and saved it back, per batch of five. The probe still
	// decrypts the blob but allocates none of the big maps, and
	// no claim save happens at all unless legacy entries need
	// ids persisted for the settle match.
	var probe struct {
		BroadcastQueue []salesBroadcastRetry `json:"broadcast_queue,omitempty"`
	}
	if ws.db == nil {
		return false
	}
	if err := ws.db.GetSetting(salesBotStateKey(scope), &probe); err != nil {
		return false
	}
	if len(probe.BroadcastQueue) == 0 {
		ws.broadcastScopeEmptyProbeGen(scope, now, gen)
		return false
	}
	var batch []salesBroadcastRetry
	legacyIDs := false
	nextDue := int64(0)
	live := 0
	for i := range probe.BroadcastQueue {
		q := &probe.BroadcastQueue[i]
		if q.Attempts >= broadcastMaxAttempts {
			continue
		}
		live++
		if q.ID == "" {
			q.ID = newBroadcastID() // legacy retry entry
			legacyIDs = true
		}
		if len(batch) < broadcastBatchSize && q.NextAt <= now {
			batch = append(batch, *q)
		} else if nextDue == 0 || q.NextAt < nextDue {
			nextDue = q.NextAt
		}
	}
	if live == 0 {
		// Only exhausted entries: one full load+save prunes them,
		// then the scope is done.
		ws.salesBotMu.Lock()
		st := ws.loadSalesBotStateForScope(scope)
		if st != nil && st.loadErr == nil {
			_ = ws.saveSalesBotStateForScope(scope, st)
		}
		ws.salesBotMu.Unlock()
		ws.unregisterBroadcastScopeGen(scope, gen)
		return false
	}
	if legacyIDs {
		// Persist the generated ids so settle can match results.
		ws.salesBotMu.Lock()
		st := ws.loadSalesBotStateForScope(scope)
		if st == nil || st.loadErr != nil {
			ws.salesBotMu.Unlock()
			return false
		}
		byChat := map[int64]string{}
		for _, q := range probe.BroadcastQueue {
			if q.ID != "" {
				byChat[q.ChatID] = q.ID
			}
		}
		for i := range st.BroadcastQueue {
			if st.BroadcastQueue[i].ID == "" {
				st.BroadcastQueue[i].ID = byChat[st.BroadcastQueue[i].ChatID]
			}
		}
		if err := ws.saveSalesBotStateForScope(scope, st); err != nil {
			log.Printf("[Broadcast] legacy-id save for scope %q failed: %v", scope, err)
			ws.salesBotMu.Unlock()
			return false
		}
		ws.salesBotMu.Unlock()
	}
	if len(batch) == 0 {
		// Work exists but none due: sleep until the earliest.
		if nextDue > now {
			ws.broadcastScopeDueAtGen(scope, nextDue, gen)
		}
		return false
	}

	// Send OUTSIDE salesBotMu, rate-limited. Round 14: bot
	// enablement is re-checked before EVERY send on fresh state —
	// disabling mid-batch stops the rest, and unattempted entries
	// stay queued (no result recorded, no attempt burned).
	results := map[string]bool{}
	for _, q := range batch {
		bot, active, _ := ws.broadcastScopeBot(scope)
		if !active {
			ws.broadcastScopeDueAtGen(scope, time.Now().Unix()+60, gen)
			break
		}
		ok := false
		if strings.TrimSpace(bot.Token) != "" {
			payload := map[string]any{
				"chat_id": q.ChatID,
				"text":    sbTruncateRunes(sbScrubBuyerText(q.Text), 4096),
			}
			sendCtx, cancel := context.WithTimeout(context.Background(), broadcastSendTimeout)
			ok = ws.telegramCall(sendCtx, bot.Token, "sendMessage", payload, nil) == nil
			cancel()
		}
		results[q.ID] = ok
		time.Sleep(broadcastSendInterval)
	}

	// Settle under the lock on the freshest state: successes drop,
	// failures back off per recipient (60s doubling, 1h cap, 5
	// attempts then dropped — the prune pass also enforces this).
	ws.salesBotMu.Lock()
	st := ws.loadSalesBotStateForScope(scope)
	if st == nil || st.loadErr != nil {
		ws.salesBotMu.Unlock()
		return true
	}
	kept := st.BroadcastQueue[:0]
	for _, q := range st.BroadcastQueue {
		ok, claimed := results[q.ID]
		if !claimed {
			kept = append(kept, q)
			continue
		}
		if ok {
			continue
		}
		q.Attempts++
		if q.Attempts >= broadcastMaxAttempts {
			continue
		}
		backoff := int64(60) << (q.Attempts - 1)
		if backoff > 3600 {
			backoff = 3600
		}
		q.NextAt = time.Now().Unix() + backoff
		kept = append(kept, q)
	}
	st.BroadcastQueue = kept
	if err := ws.saveSalesBotStateForScope(scope, st); err != nil {
		log.Printf("[Broadcast] settle save for scope %q failed: %v", scope, err)
	}
	remaining := len(st.BroadcastQueue)
	nextDue = 0
	for _, q := range st.BroadcastQueue {
		if q.Attempts >= broadcastMaxAttempts {
			continue
		}
		if nextDue == 0 || q.NextAt < nextDue {
			nextDue = q.NextAt
		}
	}
	ws.salesBotMu.Unlock()
	// Round 11 scope bookkeeping: drained scopes unregister;
	// others sleep until their next due entry.
	if remaining == 0 || nextDue == 0 {
		ws.unregisterBroadcastScopeGen(scope, gen)
	} else if len(results) < len(batch) {
		// Stopped mid-batch (disabled): retry in a minute, not in
		// a hot loop against the still-due entries.
		ws.broadcastScopeDueAtGen(scope, time.Now().Unix()+60, gen)
	} else {
		ws.broadcastScopeDueAtGen(scope, nextDue, gen)
	}
	return true
}

// --- buyer-facing server status -------------------------------------------

type serverStatusLine struct {
	Name   string
	Online bool
}

// serverStatusLines lists the servers this bot scope may show:
// master = every logical node, reseller = only their allowed
// nodes. Name + online/offline only.
func (ws *WebServer) serverStatusLines(scope string) []serverStatusLine {
	if ws.db == nil {
		return nil
	}
	now := time.Now().Unix()
	nodes, _ := ws.db.ListLogicalNodes("")
	gateways, _ := ws.db.ListGateways()
	byID := map[string]*database.Gateway{}
	for i := range gateways {
		byID[gateways[i].ID] = &gateways[i]
	}
	var allowed map[string]bool
	if scope != "" {
		r, err := ws.db.GetReseller(scope)
		if err != nil || r == nil {
			return nil
		}
		allowed = map[string]bool{}
		for _, id := range ws.allowedNodeIDsFor(r) {
			allowed[id] = true
		}
	}
	var out []serverStatusLine
	for i := range nodes {
		n := &nodes[i]
		if allowed != nil && !allowed[n.ID] {
			continue
		}
		g := byID[n.GatewayID]
		online := false
		name := strings.TrimSpace(n.Name)
		if g != nil {
			if name == "" {
				name = strings.TrimSpace(g.Name)
			}
			if isInternalGateway(g) {
				online = n.Enabled && g.Enabled &&
					(ws.defaultEngine == nil || ws.defaultNodeRunning())
			} else {
				online = n.Enabled && g.Enabled &&
					g.ApprovalStatus == database.GatewayApproved &&
					g.LastHeartbeatAt > 0 &&
					now-g.LastHeartbeatAt <= nodeOnlineWindowSeconds &&
					g.LastReportedStatus == "serving"
			}
		}
		if name == "" {
			name = "سرور"
		}
		out = append(out, serverStatusLine{Name: name, Online: online})
		if len(out) >= 50 {
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// serverStatusStateLine is the one buyer-facing status line:
// aggregate only (round 9) — individual node names/topology are
// operations data, never shown to buyers. Servers read online
// when at least one server in this bot's scope is online.
func (rt *salesBotRuntime) serverStatusStateLine(lang string) string {
	for _, line := range rt.ws.serverStatusLines(rt.ws.salesScope) {
		if line.Online {
			return shopText(lang, "🟢 سرورها: آنلاین", "🟢 Servers: Online")
		}
	}
	return shopText(lang, "🔴 سرورها: آفلاین", "🔴 Servers: Offline")
}

func (rt *salesBotRuntime) showServerStatus(chatID int64, lang string) {
	text := shopText(lang, "🖥 <b>وضعیت سرورها</b>", "🖥 <b>Server status</b>") +
		"\n\n" + rt.serverStatusStateLine(lang)
	rt.presentHTML(chatID, text, inlineKeyboard(sbMainRow(lang)))
}

// enqueueBroadcastRetry is the legacy failed-delivery entry point,
// kept for compatibility: one already-attempted delivery re-queued
// with backoff.
func (rt *salesBotRuntime) enqueueBroadcastRetry(chatID int64, text string) {
	if len(rt.state.BroadcastQueue) >= broadcastQueueCap {
		return
	}
	rt.state.BroadcastQueue = append(rt.state.BroadcastQueue, salesBroadcastRetry{
		ID: newBroadcastID(), ChatID: chatID, Text: text,
		Attempts: 1, NextAt: rt.now + 300,
	})
	if rt.ws != nil {
		rt.ws.registerBroadcastScope(rt.ws.salesScope)
	}
}
