package database

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"

	bolt "go.etcd.io/bbolt"
)

// settingEnvelopePrefix marks a settings value whose JSON body is encrypted with
// the master key. Detection is by prefix rather than by a schema field because a
// legacy record is a bare JSON document, and no JSON document can begin with 'h'
// — so the two forms can never be confused, and a database written by an older
// build stays readable.
const settingEnvelopePrefix = "wpdns:enc:v1:"

// encodeSetting marshals a value and, when a master key is available, seals it.
//
// Until v1.5.0 the settings bucket was the one place in the database that stored
// its contents in the clear: the admin password hash, the REST API key and the
// TLS paths all sat in plain JSON inside data.db, so a copied backup or a stray
// `strings data.db` handed them over even though the file was advertised as
// encrypted. The client bucket had been sealed since the beginning; this closes
// the gap rather than adding a new guarantee.
func (db *DB) encodeSetting(val any) ([]byte, error) {
	data, err := json.Marshal(val)
	if err != nil {
		return nil, err
	}
	if db.cipher == nil {
		// No key: storing cleartext is strictly better than refusing to save, and
		// the read path accepts it.
		return data, nil
	}
	sealed, err := db.cipher.EncryptString(string(data))
	if err != nil {
		return nil, fmt.Errorf("could not encrypt setting: %w", err)
	}
	return append([]byte(settingEnvelopePrefix), sealed...), nil
}

// decodeSetting unmarshals a stored value, transparently unsealing an encrypted
// envelope. A value with no envelope is read as-is, which is what makes an
// upgrade from an older database a no-op rather than a lockout.
func (db *DB) decodeSetting(data []byte, target any) error {
	if !bytes.HasPrefix(data, []byte(settingEnvelopePrefix)) {
		return json.Unmarshal(data, target)
	}
	body := string(data[len(settingEnvelopePrefix):])
	if db.cipher == nil {
		return fmt.Errorf("setting is encrypted but no master key is loaded")
	}
	plain, err := db.cipher.DecryptString(body)
	if err != nil {
		// Almost always the wrong master.key. Say which, because the fix is to
		// restore the original key, not to delete the database.
		return fmt.Errorf("could not decrypt setting (wrong master key?): %w", err)
	}
	return json.Unmarshal([]byte(plain), target)
}

// SetSetting saves any structured value as JSON in bucketSettings, encrypted with
// the master key.
//
// Two protections ride along: an existing record that cannot be
// decoded (corrupt, or sealed under another key) is never silently
// overwritten by a load-empty-then-save path — the save fails and
// the unreadable bytes survive for repair/restore; and unknown
// fields of the existing object (written by a newer same-schema
// build) are preserved instead of dropped.
func (db *DB) SetSetting(key string, val any) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSettings)
		if b == nil {
			return fmt.Errorf("settings bucket is missing")
		}
		var merged json.RawMessage
		if existing := b.Get([]byte(key)); existing != nil {
			var raw json.RawMessage
			if err := db.decodeSetting(existing, &raw); err != nil {
				return fmt.Errorf("refusing to overwrite unreadable setting %q: %w", key, err)
			}
			var err error
			merged, err = mergeUnknownFields(raw, val)
			if err != nil {
				return err
			}
		} else {
			encoded, err := json.Marshal(val)
			if err != nil {
				return err
			}
			merged = encoded
		}
		data, err := db.encodeSetting(merged)
		if err != nil {
			return err
		}
		return b.Put([]byte(key), data)
	})
}

// GetSetting loads a structured value from bucketSettings. An absent key leaves
// target untouched and reports no error, so callers can layer a config file
// default underneath; use HasSetting to tell absent from zero.
func (db *DB) GetSetting(key string, target any) error {
	return db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSettings)
		if b == nil {
			return nil
		}
		data := b.Get([]byte(key))
		if data == nil {
			return nil
		}
		return db.decodeSetting(data, target)
	})
}

// authoritativeSettingTargets contains the concrete schemas consumed during
// startup. Their fields may evolve, but their top-level representation remains
// an object. allow_all is the only authoritative scalar setting.
var authoritativeSettingTargets = map[string]func() any{
	"server":       func() any { return &ServerSettings{} },
	"dns":          func() any { return &DNSSettings{} },
	"sniproxy":     func() any { return &SNIProxySettings{} },
	"tls":          func() any { return &TLSSettings{} },
	"subscription": func() any { return &SubscriptionSettings{} },
	"auth":         func() any { return &AuthSettings{} },
	"access": func() any {
		return &struct {
			DoHTokens []string `json:"doh_tokens"`
		}{}
	},
}

// objectSettingKeys are settings whose stored shape is a JSON
// object. A backup (or a hand-edited DB) carrying e.g.
// "sales_bot_state": "garbage" used to restore cleanly and then
// read back as an empty state — wiping bot users/orders on the
// next save. Shape is validated at startup and on backup restore.
var objectSettingKeys = map[string]bool{
	"panel_brand": true, "sales_bot": true, "backup_bot": true,
	"update_settings": true, "subscription_logo": true,
	"sales_bot_state": true, "payg_settings": true,
	"sub_themes": true, "public_api": true, "ip_cert": true,
	"public_api_outbox": true,
}

func validateSettingSchema(key string, raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty JSON value")
	}
	if !json.Valid(trimmed) {
		return fmt.Errorf("invalid JSON value")
	}
	switch {
	case key == "allow_all":
		if !bytes.Equal(trimmed, []byte("true")) && !bytes.Equal(trimmed, []byte("false")) {
			return fmt.Errorf("expected a JSON boolean")
		}
		return nil
	case key == schemaVersionSettingKey:
		var v int
		if err := json.Unmarshal(trimmed, &v); err != nil || v < 0 {
			return fmt.Errorf("expected a non-negative integer schema version")
		}
		return nil
	case key == "migration":
		var markers map[string]bool
		if err := json.Unmarshal(trimmed, &markers); err != nil || markers == nil {
			return fmt.Errorf("expected a JSON object of migration markers")
		}
		return nil
	case key == "panel_admins":
		var admins []map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &admins); err != nil {
			return fmt.Errorf("expected a JSON array of admin records")
		}
		return nil
	case objectSettingKeys[key] || hasSalesBotStatePrefix(key):
		if trimmed[0] != '{' {
			return fmt.Errorf("expected a JSON object")
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &object); err != nil || object == nil {
			return fmt.Errorf("expected a non-null JSON object")
		}
		if key == "public_api" {
			var st PublicAPIState
			if err := json.Unmarshal(trimmed, &st); err != nil {
				return fmt.Errorf("invalid public_api fields: %w", err)
			}
		}
		return nil
	}
	if target, known := authoritativeSettingTargets[key]; known {
		if trimmed[0] != '{' {
			return fmt.Errorf("expected a JSON object")
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &object); err != nil {
			return fmt.Errorf("expected a JSON object: %w", err)
		}
		if object == nil {
			return fmt.Errorf("expected a non-null JSON object")
		}
		if err := json.Unmarshal(trimmed, target()); err != nil {
			return fmt.Errorf("invalid authoritative setting fields: %w", err)
		}
	}
	return nil
}

func hasSalesBotStatePrefix(key string) bool {
	return len(key) > len("sales_bot_state:") && key[:len("sales_bot_state:")] == "sales_bot_state:"
}

// ValidateBackupSetting is the stricter restore-time schema check:
// shape (validateSettingSchema) plus the semantic rules a crafted
// archive must not smuggle past the panel's own save paths
// (negative PAYG prices, duplicate/role-less admins, ...).
func ValidateBackupSetting(key string, raw json.RawMessage) error {
	if err := validateSettingSchema(key, raw); err != nil {
		return err
	}
	switch key {
	case "payg_settings":
		var s struct {
			DisplayDNSPrice      int64  `json:"display_dns_price"`
			FixedHourly          int64  `json:"fixed_hourly"`
			UserHourly           int64  `json:"user_hourly"`
			MinCharge            int64  `json:"min_charge"`
			PanelMinBalance      int64  `json:"panel_min_balance"`
			PanelDefaultNodeMode string `json:"panel_default_node_mode"`
			SellMode             string `json:"sell_mode"`
			PanelSalesCap        int    `json:"panel_sales_cap"`
			PanelDurationDays    int    `json:"panel_duration_days"`
			PanelMaxUsers        int    `json:"panel_max_users"`
			PanelProducts        []struct {
				ID                string  `json:"id"`
				BillingMode       string  `json:"billing_mode"`
				DurationDays      int     `json:"duration_days"`
				DurationMonths    int     `json:"duration_months"`
				MaxUsers          int     `json:"max_users"`
				TrafficCapGB      float64 `json:"traffic_cap_gb"`
				Price             int64   `json:"price"`
				PricePerUserMonth int64   `json:"price_per_user_month"`
			} `json:"panel_products"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("invalid payg_settings fields: %w", err)
		}
		if s.DisplayDNSPrice < 0 || s.FixedHourly < 0 || s.UserHourly < 0 ||
			s.MinCharge < 0 || s.PanelMinBalance < 0 || s.PanelSalesCap < 0 {
			return fmt.Errorf("payg_settings contains negative amounts")
		}
		if s.DisplayDNSPrice > 1000000000000 || s.FixedHourly > 1000000000000 ||
			s.UserHourly > 1000000000000 || s.MinCharge > 1000000000000 ||
			s.PanelMinBalance > 1000000000000 {
			return fmt.Errorf("payg_settings amounts out of range")
		}
		if s.PanelDurationDays < 0 || s.PanelDurationDays > 36500 ||
			s.PanelMaxUsers < 0 || s.PanelMaxUsers > 1000000 {
			return fmt.Errorf("payg_settings panel offer caps out of range")
		}
		switch s.PanelDefaultNodeMode {
		case "", NodeModeMaster, NodeModeOwn:
		default:
			return fmt.Errorf("payg_settings panel_default_node_mode %q invalid", s.PanelDefaultNodeMode)
		}
		switch s.SellMode {
		case "", "both", "dns", "panel":
		default:
			return fmt.Errorf("payg_settings sell_mode %q invalid", s.SellMode)
		}
		if len(s.PanelProducts) > 50 {
			return fmt.Errorf("payg_settings panel_products too many")
		}
		seenProducts := map[string]bool{}
		for _, p := range s.PanelProducts {
			if p.ID == "" || seenProducts[p.ID] {
				return fmt.Errorf("payg_settings panel_products duplicate or empty id")
			}
			seenProducts[p.ID] = true
			// Mirror validatePanelProducts (internal/web/payg.go),
			// including the round-84 calendar-month fields: a
			// months-only manual product (duration_days 0) is a
			// legitimate saved product and must restore, while
			// anything the save gate rejects stays rejected here.
			if p.DurationDays < 0 || p.DurationDays > 36500 ||
				p.DurationMonths < 0 || p.DurationMonths > 120 ||
				p.MaxUsers < 0 || p.MaxUsers > 1000000 ||
				p.TrafficCapGB < 0 || p.TrafficCapGB > 1<<33 ||
				p.Price < 0 || p.Price > 1000000000000 ||
				p.PricePerUserMonth < 0 || p.PricePerUserMonth > 1000000000000 {
				return fmt.Errorf("payg_settings panel product caps out of range")
			}
			switch p.BillingMode {
			case BillingPayg:
				if p.Price != 0 || p.TrafficCapGB != 0 || p.PricePerUserMonth != 0 {
					return fmt.Errorf("payg_settings payg panel product has no fixed price or traffic cap")
				}
			case BillingManual:
				if p.DurationDays <= 0 && p.DurationMonths <= 0 {
					return fmt.Errorf("payg_settings manual panel product needs duration and price")
				}
				if p.PricePerUserMonth > 0 {
					if p.DurationMonths <= 0 || p.MaxUsers <= 0 {
						return fmt.Errorf("payg_settings monthly panel product needs duration_months and max_users")
					}
					users := int64(p.MaxUsers)
					months := int64(p.DurationMonths)
					if p.PricePerUserMonth > 1000000000000/users/months {
						return fmt.Errorf("payg_settings monthly panel product price out of range")
					}
					// The save gate stores the derived total in
					// price; 0 (pre-derivation) or exactly that
					// total restores, a differing fixed price does not.
					if derived := p.PricePerUserMonth * users * months; p.Price != 0 && p.Price != derived {
						return fmt.Errorf("payg_settings panel product price disagrees with price_per_user_month")
					}
				} else if p.Price <= 0 {
					return fmt.Errorf("payg_settings manual panel product needs duration and price")
				}
			default:
				return fmt.Errorf("payg_settings panel product billing_mode %q invalid", p.BillingMode)
			}
		}
	case "panel_admins":
		var admins []struct {
			Username     string `json:"username"`
			PasswordHash string `json:"password_hash"`
			Role         string `json:"role"`
		}
		if err := json.Unmarshal(raw, &admins); err != nil {
			return fmt.Errorf("invalid panel_admins fields: %w", err)
		}
		seen := map[string]bool{}
		for _, a := range admins {
			if a.Username == "" || a.PasswordHash == "" || seen[a.Username] {
				return fmt.Errorf("panel_admins contains an incomplete or duplicate admin")
			}
			seen[a.Username] = true
			switch a.Role {
			case "admin", "operator", "viewer":
			default:
				return fmt.Errorf("panel_admins role %q invalid", a.Role)
			}
		}
	case "backup_bot":
		var s struct {
			IntervalHours int   `json:"interval_hours"`
			LastAt        int64 `json:"last_at"`
			NextRunAt     int64 `json:"next_run_at"`
		}
		if err := json.Unmarshal(raw, &s); err != nil {
			return fmt.Errorf("invalid backup_bot fields: %w", err)
		}
		if s.IntervalHours < 0 || s.LastAt < 0 || s.NextRunAt < 0 {
			return fmt.Errorf("backup_bot contains negative values")
		}
	case "public_api":
		var st PublicAPIState
		if err := json.Unmarshal(raw, &st); err != nil {
			return fmt.Errorf("invalid public_api fields: %w", err)
		}
		keyIDs, keyHashes := map[string]bool{}, map[string]bool{}
		for _, k := range st.Keys {
			if k.ID == "" || k.Hash == "" || keyIDs[k.ID] || keyHashes[k.Hash] {
				return fmt.Errorf("public_api contains an incomplete or duplicate API key")
			}
			keyIDs[k.ID], keyHashes[k.Hash] = true, true
		}
		hookIDs := map[string]bool{}
		for _, h := range st.Webhooks {
			if h.ID == "" || hookIDs[h.ID] {
				return fmt.Errorf("public_api contains an incomplete or duplicate webhook")
			}
			hookIDs[h.ID] = true
		}
	}
	return nil
}

// ValidateSettings parses every stored setting and, for encrypted envelopes,
// proves it can be opened with the loaded key. It performs no writes. Known
// authoritative records are also decoded into their concrete startup schemas.
func (db *DB) ValidateSettings() error {
	if db == nil || db.bolt == nil {
		return fmt.Errorf("database is not open")
	}
	return db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSettings)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, data []byte) error {
			var raw json.RawMessage
			if err := db.decodeSetting(data, &raw); err != nil {
				return fmt.Errorf("validate setting %q: %w", k, err)
			}
			if err := validateSettingSchema(string(k), raw); err != nil {
				return fmt.Errorf("validate setting %q: %w", k, err)
			}
			return nil
		})
	})
}

// SettingExists reports whether a setting key is present and preserves any
// transaction error. Bootstrap callers must not confuse an unreadable store with
// an absent record and proceed to write defaults over it.
func (db *DB) SettingExists(key string) (bool, error) {
	found := false
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSettings)
		if b != nil {
			found = b.Get([]byte(key)) != nil
		}
		return nil
	})
	return found, err
}

// HasSetting reports whether a key has ever been persisted. GetSetting cannot
// distinguish "absent" from "present but zero", so callers that need config-file
// values to act as a first-run default must gate on this. It is appropriate only
// where a transaction error is equivalent to absence.
func (db *DB) HasSetting(key string) bool {
	found, err := db.SettingExists(key)
	return err == nil && found
}

// encryptLegacySettings seals any settings value that is still stored in the
// clear, in one transaction.
//
// It runs on every open and is idempotent: a value that already carries the
// envelope is left byte-for-byte alone. A value that cannot be resealed is also
// left alone and reported, because a readable cleartext record is better than a
// half-written one — the daemon keeps working and the operator is told.
func (db *DB) encryptLegacySettings() (int, error) {
	if db.cipher == nil {
		return 0, nil
	}

	var legacy [][]byte
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSettings)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			if !bytes.HasPrefix(v, []byte(settingEnvelopePrefix)) {
				// The key is only valid for the life of the transaction, so copy it.
				legacy = append(legacy, append([]byte(nil), k...))
			}
			return nil
		})
	}); err != nil {
		return 0, err
	}
	if len(legacy) == 0 {
		return 0, nil
	}

	converted := 0
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketSettings)
		if b == nil {
			return nil
		}
		for _, k := range legacy {
			v := b.Get(k)
			if v == nil || bytes.HasPrefix(v, []byte(settingEnvelopePrefix)) {
				continue
			}
			sealed, err := db.cipher.EncryptString(string(v))
			if err != nil {
				log.Printf("[DB] Could not encrypt the stored setting %q: %v; it stays in cleartext.", k, err)
				continue
			}
			if err := b.Put(k, append([]byte(settingEnvelopePrefix), sealed...)); err != nil {
				return err
			}
			converted++
		}
		return nil
	})
	return converted, err
}

// GetSettingRaw returns one setting as raw JSON (backup export). The
// second result is false when the key was never stored.
func (db *DB) GetSettingRaw(key string) (json.RawMessage, bool, error) {
	var raw json.RawMessage
	if err := db.GetSetting(key, &raw); err != nil {
		return nil, false, err
	}
	if raw == nil {
		return nil, false, nil
	}
	return raw, true, nil
}

// SetSettingRaw stores raw JSON as a setting (backup restore), through
// the same encrypted envelope as every other setting.
func (db *DB) SetSettingRaw(key string, raw json.RawMessage) error {
	if !json.Valid(raw) {
		return fmt.Errorf("setting %q is not valid JSON", key)
	}
	return db.SetSetting(key, raw)
}
