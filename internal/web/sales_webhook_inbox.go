package web

import (
	"context"
	"encoding/json"
	"log"
	"sync"
	"time"
)

// Durable webhook inbox (round 4): an authenticated Telegram update
// is persisted BEFORE it is acknowledged/processed, and removed
// only after processing finishes. A crash in between no longer
// loses the update (the reseller handler used to ack first, then
// process from memory); the scheduler replays whatever is left,
// and update_id dedupe in the bot state makes replay safe.

const salesWebhookInboxKey = "sales_webhook_inbox"
const salesWebhookInboxCap = 1000

type salesInboxEntry struct {
	ID     string          `json:"id"`
	Scope  string          `json:"scope,omitempty"` // "" master, else reseller id
	Update json.RawMessage `json:"update"`
	At     int64           `json:"at"`
}

var salesInboxMu sync.Mutex

func (ws *WebServer) loadSalesInbox() []salesInboxEntry {
	var entries []salesInboxEntry
	if ws.db != nil {
		_ = ws.db.GetSetting(salesWebhookInboxKey, &entries)
	}
	if entries == nil {
		entries = []salesInboxEntry{}
	}
	return entries
}

// appendSalesInbox persists one update and returns its entry id.
// On a store failure the caller must NOT ack: Telegram redelivery
// is the fallback.
func (ws *WebServer) appendSalesInbox(scope string, update salesBotUpdate) (string, error) {
	raw, err := json.Marshal(update)
	if err != nil {
		return "", err
	}
	salesInboxMu.Lock()
	defer salesInboxMu.Unlock()
	entries := ws.loadSalesInbox()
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
	id := sbRandomHex(12)
	entries = append(entries, salesInboxEntry{
		ID: id, Scope: scope, Update: raw, At: time.Now().Unix(),
	})
	if len(entries) > salesWebhookInboxCap {
		log.Printf("[SalesBot] webhook inbox over cap, dropping %d oldest", len(entries)-salesWebhookInboxCap)
		entries = entries[len(entries)-salesWebhookInboxCap:]
	}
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
	entries := ws.loadSalesInbox()
	out := entries[:0]
	for _, e := range entries {
		if e.ID != id {
			out = append(out, e)
		}
	}
	if err := ws.db.SetSetting(salesWebhookInboxKey, out); err != nil {
		log.Printf("[SalesBot] webhook inbox cleanup failed: %v", err)
	}
}

// replaySalesInbox processes queued updates left by a crash.
// Caller holds salesBotMu. Entries whose bot/scope is gone or
// disabled are dropped (nothing could ever process them).
func (ws *WebServer) replaySalesInbox(ctx context.Context) {
	salesInboxMu.Lock()
	entries := ws.loadSalesInbox()
	salesInboxMu.Unlock()
	for _, e := range entries {
		var update salesBotUpdate
		if err := json.Unmarshal(e.Update, &update); err != nil {
			ws.removeSalesInbox(e.ID)
			continue
		}
		if e.Scope == "" {
			bot := ws.loadMasterSalesBot()
			if bot.Enabled && bot.Token != "" {
				ws.processSalesBotUpdate(ctx, bot, update)
			}
		} else {
			r, err := ws.db.GetReseller(e.Scope)
			if err == nil && r != nil && r.Enabled && r.BotEnabled && r.BotToken != "" {
				_ = ws.withResellerBotScope(r, func() {
					ws.processSalesBotUpdate(ctx, ws.loadSalesBot(), update)
				})
			}
		}
		ws.removeSalesInbox(e.ID)
	}
}
