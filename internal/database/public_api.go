package database

import (
	"errors"
	"time"
)

// Public API state (1.0.36): scoped API keys, outbound webhooks,
// their delivery log and idempotency records for money operations.
// One sealed settings record ("public_api") so webhook secrets sit
// encrypted at rest exactly like gateway secrets; API keys themselves
// are stored only as SHA-256 hashes (the raw key is shown once).

const publicAPISettingKey = "public_api"

// PublicAPIKey is one scoped key. Hash is hex SHA-256 of the raw key;
// Prefix is the visible head (rmd_live_ + 6 chars) for identification.
type PublicAPIKey struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Prefix     string   `json:"prefix"`
	Hash       string   `json:"hash"`
	Scopes     []string `json:"scopes"`
	RatePerMin int      `json:"rate_per_min,omitempty"`
	CreatedAt  int64    `json:"created_at"`
	LastUsedAt int64    `json:"last_used_at,omitempty"`
	RevokedAt  int64    `json:"revoked_at,omitempty"`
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
	return st, nil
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
	if len(st.Outbox) > 1000 {
		st.Outbox = st.Outbox[len(st.Outbox)-1000:]
	}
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
	return db.SetSetting(publicAPISettingKey, st)
}

// FindPublicAPIKeyByHash resolves a presented key hash to its record
// (nil when unknown or revoked).
func (db *DB) FindPublicAPIKeyByHash(hash string) *PublicAPIKey {
	if db == nil || hash == "" {
		return nil
	}
	st := db.LoadPublicAPIState()
	for i := range st.Keys {
		if st.Keys[i].Hash == hash && st.Keys[i].RevokedAt == 0 {
			k := st.Keys[i]
			return &k
		}
	}
	return nil
}
