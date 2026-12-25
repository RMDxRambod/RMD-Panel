package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"whiteprivatedns/internal/database"
)

// Durable webhook inbox (round 4): an authenticated Telegram update
// is persisted BEFORE it is acknowledged/processed, and removed
// only after processing finishes. A crash in between no longer
// loses the update (the reseller handler used to ack first, then
// process from memory); the scheduler replays whatever is left,
// and update_id dedupe in the bot state makes replay safe.
//
// Round 15 hardening:
//   - A failed queue READ is fail-closed everywhere: append
//     refuses (the webhook answers 500 and Telegram redelivers),
//     remove/replay leave the stored queue untouched. The old
//     load swallowed the error, returned an empty list, and the
//     next append/remove overwrote the whole queue with it.
//   - Replay removes an entry only after it was actually
//     processed. An entry whose bot/reseller is currently
//     disabled stays queued for when it is re-enabled (the old
//     replay deleted it unprocessed — a paid buyer's update
//     vanished because the bot was off at replay time). Only a
//     corrupt entry or a deleted reseller scope is dropped, and
//     that is logged.
//   - The cap refuses NEW entries (500 -> Telegram redelivery)
//     instead of silently dropping the oldest unprocessed one.

const salesWebhookInboxKey = "sales_webhook_inbox"
const salesWebhookInboxCap = 1000

// errSalesInboxFull is returned when the inbox is at cap: the
// caller must not ack, so Telegram redelivers after the queue
// drains instead of the oldest queued update being dropped.
var errSalesInboxFull = fmt.Errorf("sales webhook inbox full (%d entries)", salesWebhookInboxCap)

type salesInboxEntry struct {
	ID     string          `json:"id"`
	Scope  string          `json:"scope,omitempty"` // "" master, else reseller id
	Update json.RawMessage `json:"update"`
	At     int64           `json:"at"`
}

var salesInboxMu sync.Mutex

// loadSalesInboxErr reads the queue, distinguishing absent/empty
// from unreadable. Callers must fail closed on error: treating a
// corrupt queue as empty and saving over it destroys every
// queued update.
func (ws *WebServer) loadSalesInboxErr() ([]salesInboxEntry, error) {
	if ws.db == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	var entries []salesInboxEntry
	if err := ws.db.GetSetting(salesWebhookInboxKey, &entries); err != nil {
		return nil, err
	}
	if entries == nil {
		entries = []salesInboxEntry{}
	}
	return entries, nil
}

// appendSalesInbox persists one update and returns its entry id.
// On a store failure (including a full or unreadable queue) the
// caller must NOT ack: Telegram redelivery is the fallback.
func (ws *WebServer) appendSalesInbox(scope string, update salesBotUpdate) (string, error) {
	raw, err := json.Marshal(update)
	if err != nil {
		return "", err
	}
	salesInboxMu.Lock()
	defer salesInboxMu.Unlock()
	entries, err := ws.loadSalesInboxErr()
	if err != nil {
		log.Printf("[SalesBot] webhook inbox unreadable, refusing update for redelivery: %v", err)
		return "", err
	}
	// Same scope+update_id already queued: keep one copy.
	if update.UpdateID != 0 {
		for _, e := range entries {
			if e.Scope != scope {
				continue
			}
			var prev salesBotUpdate
			if json.Unmarshal(e.Update, &prev) == nil && prev.UpdateID == update.UpdateID {
				return e.ID, nil
			}
		}
	}
	if len(entries) >= salesWebhookInboxCap {
		// Never drop the oldest unprocessed update to make room:
		// it may carry a payment. Refuse and let Telegram
		// redeliver once replay drains the queue.
		log.Printf("[SalesBot] webhook inbox full (%d entries), refusing update %d for redelivery", len(entries), update.UpdateID)
		return "", errSalesInboxFull
	}
	if len(entries) >= salesWebhookInboxCap*9/10 {
		log.Printf("[SalesBot] webhook inbox near cap: %d/%d entries queued", len(entries), salesWebhookInboxCap)
	}
	id := sbRandomHex(12)
	entries = append(entries, salesInboxEntry{
		ID: id, Scope: scope, Update: raw, At: time.Now().Unix(),
	})
	if err := ws.db.SetSetting(salesWebhookInboxKey, entries); err != nil {
		return "", err
	}
	return id, nil
}

func (ws *WebServer) removeSalesInbox(id string) {
	if id == "" {
		return
	}
	salesInboxMu.Lock()
	defer salesInboxMu.Unlock()
	entries, err := ws.loadSalesInboxErr()
	if err != nil {
		// Fail closed: never overwrite an unreadable queue with
		// the empty list a failed read used to produce. The entry
		// stays and replay dedupe makes reprocessing safe.
		log.Printf("[SalesBot] webhook inbox cleanup skipped, queue unreadable: %v", err)
		return
	}
	out := make([]salesInboxEntry, 0, len(entries))
	found := false
	for _, e := range entries {
		if e.ID == id {
			found = true
			continue
		}
		out = append(out, e)
	}
	if !found {
		return // already gone; do not rewrite the whole queue
	}
	if err := ws.db.SetSetting(salesWebhookInboxKey, out); err != nil {
		log.Printf("[SalesBot] webhook inbox cleanup failed: %v", err)
	}
}

// replaySalesInbox processes queued updates left by a crash.
// Caller holds salesBotMu. An entry is removed only after it was
// processed; entries for a currently-disabled bot/reseller stay
// queued (round 15) so re-enabling the bot still delivers them.
func (ws *WebServer) replaySalesInbox(ctx context.Context) {
	salesInboxMu.Lock()
	entries, err := ws.loadSalesInboxErr()
	salesInboxMu.Unlock()
	if err != nil {
		log.Printf("[SalesBot] webhook inbox replay skipped, queue unreadable: %v", err)
		return
	}
	for _, e := range entries {
		var update salesBotUpdate
		if err := json.Unmarshal(e.Update, &update); err != nil {
			log.Printf("[SalesBot] webhook inbox entry %s is corrupt, dropping it: %v", e.ID, err)
			ws.removeSalesInbox(e.ID)
			continue
		}
		processed := false
		if e.Scope == "" {
			bot := ws.loadMasterSalesBot()
			if bot.Enabled && bot.Token != "" {
				ws.processSalesBotUpdate(ctx, bot, update)
				processed = true
			}
		} else {
			r, err := ws.db.GetReseller(e.Scope)
			switch {
			case errors.Is(err, database.ErrResellerNotFound) || (err == nil && r == nil):
				// The scope is gone for good; nothing can ever
				// process this entry. Drop it, loudly.
				log.Printf("[SalesBot] webhook inbox entry %s dropped: reseller scope %s deleted", e.ID, e.Scope)
				processed = true
			case err != nil:
				log.Printf("[SalesBot] webhook inbox entry %s kept: reseller lookup failed: %v", e.ID, err)
			case r.Enabled && r.BotEnabled && r.BotToken != "":
				_ = ws.withResellerBotScope(r, func() {
					ws.processSalesBotUpdate(ctx, ws.loadSalesBot(), update)
				})
				processed = true
			}
		}
		if processed {
			ws.removeSalesInbox(e.ID)
		}
		// Not processed (bot/reseller disabled): the entry stays
		// queued for a later replay after re-enable.
	}
}
