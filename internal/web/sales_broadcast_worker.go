package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"sort"
	"strings"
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
	broadcastQueueCap    = 5000
	broadcastBatchSize   = 25
	broadcastLeaseSecs   = 180
	broadcastMaxAttempts = 5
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
		for ws.drainOneBroadcastBatch() {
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

func (ws *WebServer) drainOneBroadcastBatch() bool {
	ws.broadcastMu.Lock()
	scopes := make([]string, 0, len(ws.broadcastScopes))
	for scope := range ws.broadcastScopes {
		scopes = append(scopes, scope)
	}
	cursor := ws.broadcastCursor
	ws.broadcastMu.Unlock()
	sort.Strings(scopes)
	for i, scope := range rotateScopes(scopes, cursor) {
		if ws.drainBroadcastScopeBatch(scope) {
			// Next drain starts after the scope that just
			// drained: no scope can starve the others by
			// always sorting first.
			ws.broadcastMu.Lock()
			ws.broadcastCursor = (cursor + i + 1) % len(scopes)
			ws.broadcastMu.Unlock()
			return true
		}
	}
	return false
}

func (ws *WebServer) drainBroadcastScopeBatch(scope string) bool {
	now := time.Now().Unix()
	// Claim under the lock: lease due entries so a second pass (or
	// a crash) cannot double-claim them until the lease expires.
	ws.salesBotMu.Lock()
	st := ws.loadSalesBotStateForScope(scope)
	if st == nil || st.loadErr != nil || len(st.BroadcastQueue) == 0 {
		ws.salesBotMu.Unlock()
		return false
	}
	var batch []salesBroadcastRetry
	changed := false
	for i := range st.BroadcastQueue {
		q := &st.BroadcastQueue[i]
		if q.ID == "" {
			q.ID = newBroadcastID() // legacy retry entry
			changed = true
		}
		if len(batch) < broadcastBatchSize && q.NextAt <= now && q.Attempts < broadcastMaxAttempts {
			q.NextAt = now + broadcastLeaseSecs
			batch = append(batch, *q)
			changed = true
		}
	}
	if changed {
		if err := ws.saveSalesBotStateForScope(scope, st); err != nil {
			log.Printf("[Broadcast] claim save for scope %q failed: %v", scope, err)
			ws.salesBotMu.Unlock()
			return false
		}
	}
	ws.salesBotMu.Unlock()
	if len(batch) == 0 {
		return false
	}

	// Bot settings for this scope (token only matters here).
	var bot salesBotSettings
	if scope == "" {
		bot = ws.loadMasterSalesBot()
	} else if r, err := ws.db.GetReseller(scope); err == nil && r != nil {
		bot = ws.resellerBotSettings(r)
	}

	// Send OUTSIDE salesBotMu, rate-limited.
	results := map[string]bool{}
	for _, q := range batch {
		ok := false
		if strings.TrimSpace(bot.Token) != "" {
			payload := map[string]any{
				"chat_id": q.ChatID,
				"text":    sbTruncateRunes(sbScrubBuyerText(q.Text), 4096),
			}
			ok = ws.telegramCall(context.Background(), bot.Token, "sendMessage", payload, nil) == nil
		}
		results[q.ID] = ok
		time.Sleep(broadcastSendInterval)
	}

	// Settle under the lock on the freshest state: successes drop,
	// failures back off per recipient (60s doubling, 1h cap, 5
	// attempts then dropped — the prune pass also enforces this).
	ws.salesBotMu.Lock()
	defer ws.salesBotMu.Unlock()
	st = ws.loadSalesBotStateForScope(scope)
	if st == nil || st.loadErr != nil {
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

func (rt *salesBotRuntime) showServerStatus(chatID int64, lang string) {
	lines := rt.ws.serverStatusLines(rt.ws.salesScope)
	var b strings.Builder
	b.WriteString(shopText(lang, "🖥 <b>وضعیت سرورها</b>", "🖥 <b>Server status</b>"))
	// Buyer-facing status is aggregate only (round 9): individual
	// node names/topology are operations data, never shown to
	// buyers. One line: servers online when at least one is.
	online := false
	for _, line := range lines {
		if line.Online {
			online = true
			break
		}
	}
	state := shopText(lang, "🔴 سرورها: آفلاین", "🔴 Servers: Offline")
	if online {
		state = shopText(lang, "🟢 سرورها: آنلاین", "🟢 Servers: Online")
	}
	b.WriteString("\n\n" + state)
	rt.presentHTML(chatID, b.String(), inlineKeyboard(sbMainRow(lang)))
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
