package database

import (
	"errors"
	"log"
	"sync/atomic"
	"time"
)

// Public API state (1.0.36): scoped API keys, outbound webhooks,
// their delivery log and idempotency records for money operations.
// One sealed settings record ("public_api") so webhook secrets sit
// encrypted at rest exactly like gateway secrets; API keys themselves
// are stored only as SHA-256 hashes (the raw key is shown once).

const publicAPISettingKey = "public_api"

// publicAPILastUsedKey is the separate small record for key
// last-used stamps (round 6): they used to rewrite the whole
// state blob (keys+webhooks+deliveries+idempotency+outbox) under
// the global lock once a minute per active key.
const publicAPILastUsedKey = "public_api_key_last_used"

// publicAPIQueueKey is the separate record for the webhook outbox
// + delivery log (round 9). Claim/finish/retry used to rewrite
// the whole state blob (keys+webhooks+idempotency+outbox) on
// every delivery attempt; now they touch only this small record.
// Legacy blobs carrying outbox/deliveries inline are migrated on
// first write and overlaid on read until then.
const publicAPIQueueKey = "public_api_outbox"

type publicWebhookQueue struct {
	Outbox     []PublicWebhookOutbox   `json:"outbox,omitempty"`
	Deliveries []PublicWebhookDelivery `json:"deliveries,omitempty"`
	// MoneyOverflowTotal is the cumulative count of money events
	// dropped undelivered past maxMoneyOutbox (round 15). It
	// survives delivery-log trimming, so the honest total is
	// always readable even after individual records age out.
	MoneyOverflowTotal int64 `json:"money_overflow_total,omitempty"`
}

// PublicAPIKey is one scoped key. Hash is hex SHA-256 of the raw key;
// Prefix is the visible head (rmd_live_ + 6 chars) for identification.
type PublicAPIKey struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Hash       string   `json:"hash"`
	Scopes     []string `json:"scopes"`
	RatePerMin int      `json:"rate_per_min,omitempty"`
	// RateUnlimited: explicit rate_per_min 0 (host parity).
	// Legacy keys with RatePerMin 0 and no flag keep the
	// default budget instead of becoming unlimited.
	RateUnlimited bool  `json:"rate_unlimited,omitempty"`
	ExpiresAt     int64 `json:"expires_at,omitempty"`
	// Disabled is stored inverted so legacy keys (absent)
	// stay enabled; the API view exposes enabled.
	Disabled   bool  `json:"disabled,omitempty"`
	CreatedAt  int64 `json:"created_at"`
	LastUsedAt int64 `json:"last_used_at,omitempty"`
	RevokedAt  int64 `json:"revoked_at,omitempty"`
}

// PublicWebhook is one outbound event subscription. Secret signs
// every delivery (HMAC-SHA256); it is sealed with the record and
// never returned by list views after creation.
type PublicWebhook struct {
	ID        string   `json:"id"`
	Name      string   `json:"name,omitempty"`
	URL       string   `json:"url"`
	Events    []string `json:"events"`
	Secret    string   `json:"secret"`
	Enabled   bool     `json:"enabled"`
	CreatedAt int64    `json:"created_at"`
	UpdatedAt int64    `json:"updated_at"`
}

// PublicWebhookDelivery is one delivery attempt outcome (final
// attempt of a retry chain, or the successful one).
type PublicWebhookDelivery struct {
	ID         string `json:"id"`
	WebhookID  string `json:"webhook_id"`
	Event      string `json:"event"`
	StatusCode int    `json:"status_code,omitempty"`
	Attempts   int    `json:"attempts"`
	Success    bool   `json:"success"`
	Error      string `json:"error,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	CreatedAt  int64  `json:"created_at"`
}

// PublicIdempotencyRecord stores the first response of a money
// operation under a caller-supplied Idempotency-Key (hashed with the
// route and the API key id), so a retried charge never double-applies.
type PublicIdempotencyRecord struct {
	Key       string `json:"key"` // hash, never the raw header
	Status    int    `json:"status"`
	Body      string `json:"body"`
	CreatedAt int64  `json:"created_at"`
	// BodyHash pins the request payload: the same key replayed
	// with a different payload is a 409, never the first response.
	BodyHash string `json:"body_hash,omitempty"`
	// Pending marks a reserved-but-unfinished operation. It is
	// written BEFORE the money moves; if finalising fails, the
	// pending record stays and a retry is refused instead of
	// executing the charge a second time.
	Pending bool `json:"pending,omitempty"`
	// Headers holds the replay-relevant response headers
	// (Location, Content-Type) so a replayed create answers
	// exactly like the first attempt (round 13).
	Headers map[string][]string `json:"headers,omitempty"`
}

type PublicAPIState struct {
	Keys        []PublicAPIKey            `json:"keys,omitempty"`
	Webhooks    []PublicWebhook           `json:"webhooks,omitempty"`
	Deliveries  []PublicWebhookDelivery   `json:"deliveries,omitempty"`
	Idempotency []PublicIdempotencyRecord `json:"idempotency,omitempty"`
	// Outbox is the durable webhook delivery queue: events are
	// persisted here before any delivery attempt, so a panel
	// restart (or a receiver outage longer than the old in-memory
	// retry chain) no longer loses them.
	Outbox []PublicWebhookOutbox `json:"outbox,omitempty"`
	// MoneyOverflowTotal mirrors the queue record's cumulative
	// overflow counter (see publicWebhookQueue).
	MoneyOverflowTotal int64 `json:"money_overflow_total,omitempty"`
}

// PublicWebhookOutbox is one queued webhook delivery.
type PublicWebhookOutbox struct {
	ID        string `json:"id"`
	WebhookID string `json:"webhook_id"`
	Event     string `json:"event"`
	Body      string `json:"body"`
	Attempts  int    `json:"attempts,omitempty"`
	NextAt    int64  `json:"next_at,omitempty"`
	CreatedAt int64  `json:"created_at"`
}

// maxPublicOutbox bounds queued non-money webhook deliveries.
// Money events (wallet.charged / order.paid) are never trimmed to
// make room for noise (round 14: the old flat 1000-entry cut
// silently deleted the oldest unsent entries, money included,
// whenever a receiver outage let the queue grow past the cap).
const maxPublicOutbox = 1000

// maxMoneyOutbox is the honest hard cap on queued money events
// (round 15). Round 14 kept money entries without any bound, so a
// dead receiver plus steady sales grew the single queue record —
// rewritten whole on every emit/claim/finish — without limit.
// Past this cap the oldest undelivered money entries leave the
// queue ONLY as explicit failed-delivery records (see
// trimPublicOutbox): visible in the deliveries API and logged,
// never silently deleted. The ledger remains the source of truth
// for the money itself; the record names the event that could not
// be delivered so the operator can reconcile.
const maxMoneyOutbox = 5000

// moneyOutboxWarnAt logs a warning as the money queue approaches
// the cap, while there is still time to fix the receiver.
const moneyOutboxWarnAt = 4000

var moneyOutboxWarnedAt atomic.Int64

func isMoneyWebhookEvent(event string) bool {
	return event == "wallet.charged" || event == "order.paid"
}

// trimPublicOutbox enforces the queue bounds and reports what it
// removed: overflow holds one failed-delivery record per money
// entry pushed past maxMoneyOutbox (oldest first), droppedNoise
// counts trimmed non-money entries. Callers append overflow to
// the delivery log in the same write, so a money event is never
// dropped silently.
func trimPublicOutbox(outbox []PublicWebhookOutbox) (kept []PublicWebhookOutbox, overflow []PublicWebhookDelivery, droppedNoise int) {
	money := 0
	for _, e := range outbox {
		if isMoneyWebhookEvent(e.Event) {
			money++
		}
	}
	if money >= moneyOutboxWarnAt {
		// Warn at most hourly: every emit/claim passes through
		// here during the outage that caused the backlog.
		now := time.Now().Unix()
		if last := moneyOutboxWarnedAt.Load(); now-last >= 3600 &&
			moneyOutboxWarnedAt.CompareAndSwap(last, now) {
			log.Printf("[WEBHOOK] money outbox at %d queued events (cap %d): receiver outage? deliveries are backing up", money, maxMoneyOutbox)
		}
	}
	dropMoney := money - maxMoneyOutbox
	if dropMoney < 0 {
		dropMoney = 0
	}
	keepNonMoney := maxPublicOutbox - (money - dropMoney)
	if keepNonMoney < 0 {
		keepNonMoney = 0
	}
	dropNoise := (len(outbox) - money) - keepNonMoney
	if dropNoise < 0 {
		dropNoise = 0
	}
	if dropMoney == 0 && dropNoise == 0 {
		return outbox, nil, 0
	}
	kept = outbox[:0]
	for _, e := range outbox {
		if isMoneyWebhookEvent(e.Event) {
			if dropMoney > 0 {
				dropMoney--
				overflow = append(overflow, PublicWebhookDelivery{
					ID: e.ID, WebhookID: e.WebhookID, Event: e.Event,
					CreatedAt: e.CreatedAt, Attempts: e.Attempts,
					Error: "outbox_overflow: money event dropped undelivered after the queue cap; reconcile from the wallet/order ledger",
				})
				continue
			}
		} else if dropNoise > 0 {
			dropNoise--
			droppedNoise++
			continue
		}
		kept = append(kept, e)
	}
	if len(overflow) > 0 {
		log.Printf("[WEBHOOK] money outbox overflow: %d undelivered money event(s) recorded as failed deliveries (cap %d)", len(overflow), maxMoneyOutbox)
	}
	if droppedNoise > 0 {
		log.Printf("[WEBHOOK] outbox trimmed %d oldest non-money event(s) past the %d cap", droppedNoise, maxPublicOutbox)
	}
	return kept, overflow, droppedNoise
}

// applyOutboxTrim trims st.Outbox and folds any money overflow
// into the delivery log (same record write, so the failure record
// cannot be lost between the drop and its log entry).
func applyOutboxTrim(st *PublicAPIState) {
	kept, overflow, _ := trimPublicOutbox(st.Outbox)
	st.Outbox = kept
	if len(overflow) > 0 {
		st.Deliveries = append(st.Deliveries, overflow...)
		st.MoneyOverflowTotal += int64(len(overflow))
	}
}

const (
	maxPublicDeliveries = 200
	// Idempotency records are money-safety state, not a cache:
	// they live 30 days and are never evicted early to make room.
	// The old silent 500-record truncation meant a retry after
	// eviction charged twice.
	MaxPublicIdempotency     = 5000
	IdempotencyRetentionSecs = 30 * 24 * 3600
)

// LoadPublicAPIState reads the record (empty when absent).
func (db *DB) LoadPublicAPIState() PublicAPIState {
	st, _ := db.LoadPublicAPIStateErr()
	return st
}

// LoadPublicAPIStateErr distinguishes absent from unreadable: a
// corrupt record must never be treated as empty and then saved
// over (wiping every API key and webhook).
func (db *DB) LoadPublicAPIStateErr() (PublicAPIState, error) {
	var st PublicAPIState
	if db == nil {
		return st, nil
	}
	if err := db.GetSetting(publicAPISettingKey, &st); err != nil {
		return PublicAPIState{}, err
	}
	if db.HasSetting(publicAPIQueueKey) {
		var q publicWebhookQueue
		if err := db.GetSetting(publicAPIQueueKey, &q); err != nil {
			return PublicAPIState{}, err
		}
		st.Outbox, st.Deliveries = q.Outbox, q.Deliveries
		st.MoneyOverflowTotal = q.MoneyOverflowTotal
	}
	db.overlayPublicAPILastUsed(&st)
	return st, nil
}

// overlayPublicAPILastUsed folds the separate last-used record
// (and unflushed in-memory stamps) over the blob's values.
func (db *DB) overlayPublicAPILastUsed(st *PublicAPIState) {
	stored := map[string]int64{}
	_ = db.GetSetting(publicAPILastUsedKey, &stored)
	db.publicAPICacheMu.Lock()
	for id, at := range db.publicAPILastUsed {
		if at > stored[id] {
			stored[id] = at
		}
	}
	db.publicAPICacheMu.Unlock()
	for i := range st.Keys {
		if at := stored[st.Keys[i].ID]; at > st.Keys[i].LastUsedAt {
			st.Keys[i].LastUsedAt = at
		}
	}
}

// NotePublicAPIKeyUsed records a key use in memory and flushes
// the small separate record at most once a minute — never the
// whole state blob, never under publicAPIMu.
func (db *DB) NotePublicAPIKeyUsed(id string) {
	if db == nil || id == "" {
		return
	}
	now := time.Now().Unix()
	db.publicAPICacheMu.Lock()
	if db.publicAPILastUsed == nil {
		db.publicAPILastUsed = map[string]int64{}
	}
	db.publicAPILastUsed[id] = now
	flush := now-db.publicAPILastFlush >= 60
	if flush {
		db.publicAPILastFlush = now
	}
	snapshot := map[string]int64{}
	for k, v := range db.publicAPILastUsed {
		snapshot[k] = v
	}
	db.publicAPICacheMu.Unlock()
	if !flush {
		return
	}
	stored := map[string]int64{}
	_ = db.GetSetting(publicAPILastUsedKey, &stored)
	for k, v := range snapshot {
		if v > stored[k] {
			stored[k] = v
		}
	}
	// Round 11: stamps older than ~180 days are dropped so the
	// record cannot grow without bound across key churn (deleted
	// keys are pruned exactly on mutation; this bounds the rest).
	cutoff := now - 180*24*3600
	for k, v := range stored {
		if v < cutoff {
			delete(stored, k)
		}
	}
	db.publicAPICacheMu.Lock()
	for k, v := range db.publicAPILastUsed {
		if v < cutoff {
			delete(db.publicAPILastUsed, k)
		}
	}
	db.publicAPICacheMu.Unlock()
	_ = db.SetSetting(publicAPILastUsedKey, stored)
}

// MutatePublicAPIState runs fn against the state under the store
// lock and persists it once. fn returning an error aborts the save.
// A nil DB is an error, never a fake success: callers hand out
// one-time secrets (API keys, webhook secrets) on the strength of
// this save, so "no database" must not read as "stored".
func (db *DB) MutatePublicAPIState(fn func(*PublicAPIState) error) error {
	if db == nil {
		return errors.New("database unavailable")
	}
	db.publicAPIMu.Lock()
	defer db.publicAPIMu.Unlock()
	st, err := db.LoadPublicAPIStateErr()
	if err != nil {
		return err
	}
	if err := fn(&st); err != nil {
		return err
	}
	applyOutboxTrim(&st)
	if len(st.Deliveries) > maxPublicDeliveries {
		st.Deliveries = st.Deliveries[len(st.Deliveries)-maxPublicDeliveries:]
	}
	if len(st.Idempotency) > 0 {
		cutoff := time.Now().Unix() - IdempotencyRetentionSecs
		kept := st.Idempotency[:0]
		for _, rec := range st.Idempotency {
			if rec.CreatedAt >= cutoff {
				kept = append(kept, rec)
			}
		}
		st.Idempotency = kept
	}
	// Queue record first, then the stripped main blob: a crash
	// between them leaves the queue authoritative (overlay wins)
	// and the legacy inline copy stale-but-ignored.
	if err := db.SetSetting(publicAPIQueueKey, publicWebhookQueue{
		Outbox: st.Outbox, Deliveries: st.Deliveries,
		MoneyOverflowTotal: st.MoneyOverflowTotal,
	}); err != nil {
		return err
	}
	st.Outbox, st.Deliveries, st.MoneyOverflowTotal = nil, nil, 0
	if err := db.SetSetting(publicAPISettingKey, st); err != nil {
		return err
	}
	db.publicAPICacheMu.Lock()
	db.publicAPIKeyCache = nil
	db.publicAPICacheGen++
	// Round 11: prune last-used stamps for keys that no longer
	// exist — the map/record grew forever across key churn.
	live := map[string]bool{}
	for i := range st.Keys {
		live[st.Keys[i].ID] = true
	}
	for id := range db.publicAPILastUsed {
		if !live[id] {
			delete(db.publicAPILastUsed, id)
		}
	}
	db.publicAPICacheMu.Unlock()
	db.prunePublicAPILastUsedRecord(live)
	return nil
}

// prunePublicAPILastUsedRecord drops stored last-used stamps for
// deleted keys (round 11). Best-effort: a failed prune only leaves
// the old record for the next mutation to retry.
func (db *DB) prunePublicAPILastUsedRecord(live map[string]bool) {
	stored := map[string]int64{}
	if err := db.GetSetting(publicAPILastUsedKey, &stored); err != nil || len(stored) == 0 {
		return
	}
	changed := false
	for id := range stored {
		if !live[id] {
			delete(stored, id)
			changed = true
		}
	}
	if changed {
		_ = db.SetSetting(publicAPILastUsedKey, stored)
	}
}

// MutatePublicWebhookQueue runs fn against only the outbox +
// delivery log and persists only that small record (round 9).
// fn receives a PublicAPIState with just Outbox/Deliveries set;
// the claim/finish/retry/emit paths use it so a delivery attempt
// never rewrites keys/webhooks/idempotency.
func (db *DB) MutatePublicWebhookQueue(fn func(*PublicAPIState) error) error {
	if db == nil {
		return errors.New("database unavailable")
	}
	db.publicAPIMu.Lock()
	defer db.publicAPIMu.Unlock()
	var st PublicAPIState
	if db.HasSetting(publicAPIQueueKey) {
		var q publicWebhookQueue
		if err := db.GetSetting(publicAPIQueueKey, &q); err != nil {
			return err
		}
		st.Outbox, st.Deliveries = q.Outbox, q.Deliveries
		st.MoneyOverflowTotal = q.MoneyOverflowTotal
	} else {
		// Legacy inline queue: adopt it (the write below creates
		// the separate record; the next full mutation strips the
		// inline copy from the main blob).
		var full PublicAPIState
		if err := db.GetSetting(publicAPISettingKey, &full); err != nil {
			return err
		}
		st.Outbox, st.Deliveries = full.Outbox, full.Deliveries
		st.MoneyOverflowTotal = full.MoneyOverflowTotal
	}
	if err := fn(&st); err != nil {
		return err
	}
	applyOutboxTrim(&st)
	if len(st.Deliveries) > maxPublicDeliveries {
		st.Deliveries = st.Deliveries[len(st.Deliveries)-maxPublicDeliveries:]
	}
	return db.SetSetting(publicAPIQueueKey, publicWebhookQueue{
		Outbox: st.Outbox, Deliveries: st.Deliveries,
		MoneyOverflowTotal: st.MoneyOverflowTotal,
	})
}

// LoadPublicWebhooks reads only the webhook subscriptions (round
// 15): emit used to load the whole state — keys, idempotency,
// outbox, deliveries, last-used — just to find subscribers, then
// load the queue again to append. The main blob still decrypts
// whole (one sealed record), but the queue record is untouched.
func (db *DB) LoadPublicWebhooks() ([]PublicWebhook, error) {
	if db == nil {
		return nil, nil
	}
	var st PublicAPIState
	if err := db.GetSetting(publicAPISettingKey, &st); err != nil {
		return nil, err
	}
	return st.Webhooks, nil
}

// AppendPublicWebhookOutbox appends entries in ONE queue-record
// write (round 15): a burst of money events (bulk charge flush)
// used to rewrite the whole queue once per event — O(n^2) bytes
// under publicAPIMu. Trim/overflow rules apply as in every queue
// mutation.
func (db *DB) AppendPublicWebhookOutbox(entries []PublicWebhookOutbox) error {
	if len(entries) == 0 {
		return nil
	}
	return db.MutatePublicWebhookQueue(func(st *PublicAPIState) error {
		st.Outbox = append(st.Outbox, entries...)
		return nil
	})
}

// FindPublicAPIKeyByHash resolves a presented key hash to its record
// (nil when unknown or revoked). Served from an in-memory index
// (round 6): the old path decrypted the whole state blob on every
// API request. The index is invalidated by every mutation and
// expires after 30s, bounding staleness from out-of-band writes
// (backup restore) to half a minute.
func (db *DB) FindPublicAPIKeyByHash(hash string) *PublicAPIKey {
	if db == nil || hash == "" {
		return nil
	}
	for {
		now := time.Now().Unix()
		db.publicAPICacheMu.Lock()
		if db.publicAPIKeyCache != nil && now-db.publicAPIKeyCacheAt < 30 {
			k, ok := db.publicAPIKeyCache[hash]
			lastUsed := db.publicAPILastUsed[k.ID]
			db.publicAPICacheMu.Unlock()
			if !ok || k.Disabled || k.RevokedAt != 0 ||
				(k.ExpiresAt != 0 && k.ExpiresAt <= now) {
				return nil
			}
			if lastUsed > k.LastUsedAt {
				k.LastUsedAt = lastUsed
			}
			return &k
		}
		db.publicAPICacheMu.Unlock()
		// Round 11 singleflight: one goroutine rebuilds the index;
		// the rest wait and then hit the fresh cache instead of
		// each decrypting the whole state blob (stampede).
		db.publicAPIKeyLoadMu.Lock()
		now = time.Now().Unix()
		db.publicAPICacheMu.Lock()
		if db.publicAPIKeyCache != nil && now-db.publicAPIKeyCacheAt < 30 {
			db.publicAPICacheMu.Unlock()
			db.publicAPIKeyLoadMu.Unlock()
			continue
		}
		gen := db.publicAPICacheGen
		db.publicAPICacheMu.Unlock()
		st := db.LoadPublicAPIState()
		cache := map[string]PublicAPIKey{}
		var found *PublicAPIKey
		for i := range st.Keys {
			if st.Keys[i].RevokedAt == 0 && !st.Keys[i].Disabled &&
				(st.Keys[i].ExpiresAt == 0 || st.Keys[i].ExpiresAt > now) && st.Keys[i].Hash != "" {
				cache[st.Keys[i].Hash] = st.Keys[i]
				if st.Keys[i].Hash == hash {
					k := st.Keys[i]
					found = &k
				}
			}
		}
		db.publicAPICacheMu.Lock()
		if db.publicAPICacheGen != gen {
			// Round 11: a mutation (e.g. revoke) landed while this
			// snapshot was loading. Installing it would resurrect
			// the revoked key for up to 30s; discard and reload.
			db.publicAPICacheMu.Unlock()
			db.publicAPIKeyLoadMu.Unlock()
			continue
		}
		db.publicAPIKeyCache = cache
		db.publicAPIKeyCacheAt = now
		db.publicAPICacheMu.Unlock()
		db.publicAPIKeyLoadMu.Unlock()
		return found
	}
}
