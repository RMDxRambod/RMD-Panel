package database

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

var (
	ErrClientNotFound = errors.New("client not found")
	ErrClientExpired  = errors.New("client account has expired")
	// ErrClientSuspended is the toggle-off state an operator set deliberately, as
	// distinct from expiry which is the calendar. The portal registration path
	// refuses both (Phase B, Mantis C-01), but a subscriber reading the error
	// deserves to know which one hit them.
	ErrClientSuspended = errors.New("client account is suspended")
	// ErrQuotaExceeded mirrors the resolver's own enforcement decision on the
	// registration path (Phase B, Mantis C-02): an account whose allowance is
	// spent can read its portal but cannot move its binding until the cycle
	// resets or the operator intervenes.
	ErrQuotaExceeded = errors.New("client traffic quota is exhausted")
	// ErrDuplicateIPConflict reports that the address being bound is already
	// the registered address of a different subscription (Phase B, C-04). The
	// HTTP layer answers 409; neither account is disabled — CGNAT makes shared
	// addresses ordinary, and auto-suspending paying subscribers over one is
	// the cure killing the patient.
	ErrDuplicateIPConflict = errors.New("address already registered to another subscription")
	// ErrSecretMismatch is what the registration API reports when the supplied
	// register secret does not match (Phase B, Mantis C-03). The HTTP layer
	// deliberately maps this onto the same answer as an unknown token, so a
	// prober cannot tell a valid token with a wrong secret from a dead one.
	ErrSecretMismatch = errors.New("registration secret does not match")
	// ErrDuplicateClientToken / ErrDuplicateClientUUID refuse a
	// second account carrying an identity another account owns:
	// token lookup and UUID routing would be ambiguous.
	ErrDuplicateClientToken = errors.New("client token already exists")
	ErrDuplicateClientUUID  = errors.New("client UUID already exists")
)

// lastSeenWriteInterval bounds how often a repeat visit from an address that is
// already registered is written back.
//
// The subscription portal is a public URL whose only credential is the token in
// the path, so a subscriber — or a bot holding one valid token — can refresh it
// as fast as it likes. Every visit used to force a bbolt write transaction, an
// fsync, purely to move LastSeen forward by a second. A minute of granularity is
// finer than the dashboard displays and costs nothing an operator can see.
const lastSeenWriteInterval = time.Minute

// encClient is the on-disk shape of a client account.
//
// Token/TokenEnc/TokenMAC carry one value in three possible forms. Until v1.5.0
// the subscription token — the credential a subscriber pastes into their client,
// and the thing a reseller actually sells — was written to `token` in the clear,
// so a copied data.db handed over every live subscription even though the name
// and IP next to it were sealed. It is now sealed into TokenEnc, with TokenMAC
// as the lookup fingerprint (see crypto.Cipher.BlindIndex). Token is still read
// so a database written by an older build keeps working, and is still written
// when no master key is loaded, because refusing to save is worse.
type encClient struct {
	ID      string `json:"id"`
	UUID    string `json:"uuid"`
	NameEnc string `json:"name_enc"`
	// CustomerEnc seals the customer display name like Name
	// (round 35 host parity); absent on legacy records.
	CustomerEnc       string    `json:"customer_enc,omitempty"`
	Token             string    `json:"token,omitempty"`
	TokenEnc          string    `json:"token_enc,omitempty"`
	TokenMAC          string    `json:"token_mac,omitempty"`
	RegisterSecretEnc string    `json:"register_secret_enc,omitempty"`
	AllowedIPEnc      string    `json:"allowed_ip_enc"`
	AllowedIPMACs     []string  `json:"allowed_ip_macs,omitempty"`
	TrafficLimitGB    float64   `json:"traffic_limit_gb"`
	MaxClients        int       `json:"max_clients,omitempty"`
	TrafficUsedBytes  uint64    `json:"traffic_used_bytes"`
	ExpiresAt         time.Time `json:"expires_at"`
	CreatedAt         time.Time `json:"created_at"`
	LastSeen          time.Time `json:"last_seen"`
	TotalQueries      uint64    `json:"total_queries"`
	Enabled           bool      `json:"enabled"`
	Note              string    `json:"note"`
	CustomPolicies    []string  `json:"custom_policies"`
	ProfilePlan       string    `json:"profile_plan,omitempty"`

	// The recurring-quota fields are stored in the clear beside the limit they
	// govern. A cycle name and two counters say nothing about who the subscriber is
	// or where they connect from, which is what the sealed fields exist to protect,
	// and keeping them readable means a reset boundary can be computed without a
	// master key being loaded.
	TrafficResetCycle     string    `json:"traffic_reset_cycle"`
	TrafficResetAnchor    time.Time `json:"traffic_reset_anchor"`
	TrafficResetCount     uint64    `json:"traffic_reset_count"`
	TrafficPrevCycleBytes uint64    `json:"traffic_prev_cycle_bytes"`
	TrafficManualResetAt  int64     `json:"traffic_manual_reset_at,omitempty"`
	OwnerResellerID       string    `json:"owner_reseller_id,omitempty"`
	NodeID                string    `json:"node_id,omitempty"`
	// ServiceSuspended is carried by the codec but recomputed from
	// the owner wallet on every effective read; the stored copy is
	// never authoritative.
	ServiceSuspended bool `json:"service_suspended,omitempty"`
	// LastBulkRenewKey is a batch hash, not identity data; stored
	// in the clear like the traffic-cycle fields (round 15).
	LastBulkRenewKey string `json:"last_bulk_renew_key,omitempty"`
	// Last plain query summary (round 83), clear like the
	// traffic fields: a timestamp/protocol/action and the
	// already-registered source address.
	LastPlainQueryAt       int64  `json:"last_plain_query_at,omitempty"`
	LastPlainQueryProtocol string `json:"last_plain_query_protocol,omitempty"`
	LastPlainQueryAction   string `json:"last_plain_query_action,omitempty"`
	LastPlainQueryIP       string `json:"last_plain_query_ip,omitempty"`
}

// plainToken returns the plaintext subscription token of a stored record,
// whichever form it was written in. A record sealed with a different master key
// reports the failure rather than silently reading as tokenless: a tokenless
// record is an account nobody can authenticate to, and saving one back would
// destroy the subscriber's credential for good.
func (db *DB) plainToken(enc *encClient) (string, error) {
	if enc.TokenEnc == "" {
		return enc.Token, nil
	}
	plain, err := db.cipher.DecryptString(enc.TokenEnc)
	if err != nil {
		return "", fmt.Errorf("could not decrypt the token of client %q (wrong master key?): %w", enc.ID, err)
	}
	return plain, nil
}

func GenerateUUID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	buf[6] = (buf[6] & 0x0f) | 0x40 // Version 4
	buf[8] = (buf[8] & 0x3f) | 0x80 // Variant RFC 4122
	return fmt.Sprintf("%x-%x-%x-%x-%x", buf[0:4], buf[4:6], buf[6:8], buf[8:10], buf[10:16])
}

// (db *DB).generateDeterministicUUID derives a stable UUID from the record's ID
// and secret token when the record carries none. It is an HMAC-SHA256 under the
// master key's HKDF-derived blind-index subkey — the same key the token lookup
// MAC uses — so the commitment is keyed and offline brute-force of the token
// from a published UUID would require the master key itself (v2.1.0 A-02
// remediation; the previous form was an MD5 over a source-published salt,
// giving every observer of a portal-rendered UUID a free oracle).
//
// Records that already carry a UUID keep it unchanged; only derivations
// performed after this change use the new construction.
func (db *DB) generateDeterministicUUID(id, token string) string {
	if db == nil || db.cipher == nil {
		return GenerateUUID()
	}
	mac := db.cipher.BlindIndex(id + ":" + token)
	// Fold the MAC into UUIDv4-shaped bytes: 16 bytes of hash, version/variant
	// bits set, hex-formatted exactly as the previous scheme's output was.
	sum := sha256.Sum256([]byte(mac))
	var h [16]byte
	copy(h[:], sum[:16])
	h[6] = (h[6] & 0x0f) | 0x40
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

func (db *DB) packClient(c Client) ([]byte, error) {
	// Every secret in the record is sealed, so there is no half-encrypted shape to
	// fall back to. Refusing here says why, instead of failing further down with
	// "cipher is uninitialized" from inside the AES layer.
	if db.cipher == nil {
		return nil, errors.New("cannot store a client while no master key is loaded")
	}

	if c.UUID == "" {
		if c.ID != "" && c.Token != "" {
			c.UUID = db.generateDeterministicUUID(c.ID, c.Token)
		} else {
			c.UUID = GenerateUUID()
		}
	}

	nameEnc, err := db.cipher.EncryptString(c.Name)
	if err != nil {
		return nil, err
	}
	var customerEnc string
	if c.Customer != "" {
		customerEnc, err = db.cipher.EncryptString(c.Customer)
		if err != nil {
			return nil, err
		}
	}

	ipData, err := json.Marshal(c.AllowedIPs)
	if err != nil {
		return nil, err
	}
	if c.AllowedIPs == nil {
		ipData = []byte(`[]`)
	}
	ipEnc, err := db.cipher.EncryptString(string(ipData))
	if err != nil {
		return nil, err
	}

	tokenEnc, err := db.cipher.EncryptString(c.Token)
	if err != nil {
		return nil, fmt.Errorf("could not encrypt the token of client %q: %w", c.ID, err)
	}

	// The register secret is sealed beside the token: it is the second
	// credential of the IP-registration API (Phase B, Mantis C-03).
	var secretEnc string
	if c.RegisterSecret != "" {
		secretEnc, err = db.cipher.EncryptString(c.RegisterSecret)
		if err != nil {
			return nil, fmt.Errorf("could not encrypt the register secret of client %q: %w", c.ID, err)
		}
	}

	enc := encClient{
		ID:                c.ID,
		UUID:              c.UUID,
		NameEnc:           nameEnc,
		CustomerEnc:       customerEnc,
		TokenEnc:          tokenEnc,
		TokenMAC:          db.cipher.BlindIndex(c.Token),
		RegisterSecretEnc: secretEnc,
		AllowedIPEnc:      ipEnc,
		AllowedIPMACs:     db.ipMACs(c.AllowedIPs),
		TrafficLimitGB:    c.TrafficLimitGB,
		MaxClients:        c.MaxClients,
		TrafficUsedBytes:  c.TrafficUsedBytes,
		ExpiresAt:         c.ExpiresAt,
		CreatedAt:         c.CreatedAt,
		LastSeen:          c.LastSeen,
		TotalQueries:      c.TotalQueries,
		Enabled:           c.Enabled,
		Note:              c.Note,
		CustomPolicies:    c.CustomPolicies,
		ProfilePlan:       c.ProfilePlan,

		TrafficResetCycle:      c.TrafficResetCycle,
		TrafficResetAnchor:     c.TrafficResetAnchor,
		TrafficResetCount:      c.TrafficResetCount,
		TrafficPrevCycleBytes:  c.TrafficPrevCycleBytes,
		TrafficManualResetAt:   c.TrafficManualResetAt,
		OwnerResellerID:        c.OwnerResellerID,
		ServiceSuspended:       c.ServiceSuspended,
		NodeID:                 c.NodeID,
		LastBulkRenewKey:       c.LastBulkRenewKey,
		LastPlainQueryAt:       c.LastPlainQueryAt,
		LastPlainQueryProtocol: c.LastPlainQueryProtocol,
		LastPlainQueryAction:   c.LastPlainQueryAction,
		LastPlainQueryIP:       c.LastPlainQueryIP,
	}

	return json.Marshal(enc)
}

func (db *DB) unpackClient(data []byte) (*Client, error) {
	var enc encClient
	if err := json.Unmarshal(data, &enc); err != nil {
		return nil, err
	}

	name, err := db.cipher.DecryptString(enc.NameEnc)
	if err != nil {
		name = "Decryption Failed"
	}
	customer := ""
	if enc.CustomerEnc != "" {
		if plain, err := db.cipher.DecryptString(enc.CustomerEnc); err == nil {
			customer = plain
		}
	}

	token, err := db.plainToken(&enc)
	if err != nil {
		return nil, err
	}

	var ips []string
	if enc.AllowedIPEnc != "" {
		decIPs, err := db.cipher.DecryptString(enc.AllowedIPEnc)
		if err == nil {
			_ = json.Unmarshal([]byte(decIPs), &ips)
		}
	}
	if ips == nil {
		ips = []string{}
	}

	uuid := enc.UUID
	if uuid == "" {
		// Derived from the plaintext token, so a record that had no UUID keeps the
		// same one after the token is sealed.
		uuid = db.generateDeterministicUUID(enc.ID, token)
	}

	customPolicies := enc.CustomPolicies
	if customPolicies == nil {
		customPolicies = []string{}
	}

	// Decrypt the register secret. An empty value is the legacy shape — records
	// written before Phase B have none, and the client service backfills one.
	registerSecret := ""
	if enc.RegisterSecretEnc != "" {
		if plain, err := db.cipher.DecryptString(enc.RegisterSecretEnc); err == nil {
			registerSecret = plain
		}
	}

	return &Client{
		ID:               enc.ID,
		UUID:             uuid,
		Name:             name,
		Customer:         customer,
		Token:            token,
		AllowedIPs:       ips,
		RegisterSecret:   registerSecret,
		TrafficLimitGB:   enc.TrafficLimitGB,
		MaxClients:       enc.MaxClients,
		TrafficUsedBytes: enc.TrafficUsedBytes,
		ExpiresAt:        enc.ExpiresAt,
		CreatedAt:        enc.CreatedAt,
		LastSeen:         enc.LastSeen,
		TotalQueries:     enc.TotalQueries,
		Enabled:          enc.Enabled,
		Note:             enc.Note,
		CustomPolicies:   customPolicies,
		ProfilePlan:      enc.ProfilePlan,

		TrafficResetCycle:      enc.TrafficResetCycle,
		TrafficResetAnchor:     enc.TrafficResetAnchor,
		TrafficResetCount:      enc.TrafficResetCount,
		TrafficPrevCycleBytes:  enc.TrafficPrevCycleBytes,
		TrafficManualResetAt:   enc.TrafficManualResetAt,
		OwnerResellerID:        enc.OwnerResellerID,
		ServiceSuspended:       enc.ServiceSuspended,
		NodeID:                 enc.NodeID,
		LastBulkRenewKey:       enc.LastBulkRenewKey,
		LastPlainQueryAt:       enc.LastPlainQueryAt,
		LastPlainQueryProtocol: enc.LastPlainQueryProtocol,
		LastPlainQueryAction:   enc.LastPlainQueryAction,
		LastPlainQueryIP:       enc.LastPlainQueryIP,
		StoredEnabled:          enc.Enabled,
	}, nil
}

// ValidateClients proves every stored client record can be parsed and every
// authoritative encrypted field can be opened with the loaded master key. It is
// read-only and is intended to run before any startup migration is authorized.
func (db *DB) ValidateClients() error {
	if db == nil || db.bolt == nil {
		return errors.New("database is not open")
	}
	return db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, data []byte) error {
			if err := db.validateClient(k, data); err != nil {
				return fmt.Errorf("validate client %q: %w", k, err)
			}
			return nil
		})
	})
}

func (db *DB) validateClient(bucketKey, data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("record must be a JSON object")
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &object); err != nil {
		return fmt.Errorf("decode record: %w", err)
	}
	if object == nil {
		return errors.New("record must be a non-null JSON object")
	}
	var enc encClient
	if err := json.Unmarshal(trimmed, &enc); err != nil {
		return fmt.Errorf("decode record: %w", err)
	}
	if enc.ID == "" {
		return errors.New("client ID is empty")
	}
	if enc.ID != string(bucketKey) {
		return fmt.Errorf("stored ID %q does not match bucket key %q", enc.ID, bucketKey)
	}
	if enc.NameEnc == "" {
		return errors.New("encrypted client name is missing")
	}
	switch {
	case enc.Token != "" && enc.TokenEnc != "":
		return errors.New("both legacy and encrypted token forms are present")
	case enc.Token == "" && enc.TokenEnc == "":
		return errors.New("client token is missing")
	case enc.TokenEnc != "" && enc.TokenMAC == "":
		return errors.New("encrypted client token fingerprint is missing")
	case enc.TokenEnc == "" && enc.TokenMAC != "":
		return errors.New("client token fingerprint has no encrypted token")
	}
	if db.cipher == nil {
		return errors.New("client record requires a master key")
	}
	for name, sealed := range map[string]string{
		"name": enc.NameEnc, "token": enc.TokenEnc, "allowed IPs": enc.AllowedIPEnc, "register secret": enc.RegisterSecretEnc,
	} {
		if sealed == "" {
			continue
		}
		plain, err := db.cipher.DecryptString(sealed)
		if err != nil {
			return fmt.Errorf("decrypt %s (wrong master key?): %w", name, err)
		}
		if name == "name" && plain == "" {
			return errors.New("client name is empty")
		}
		if name == "token" {
			if plain == "" {
				return errors.New("client token is empty")
			}
			wantMAC := db.cipher.BlindIndex(plain)
			if subtle.ConstantTimeCompare([]byte(enc.TokenMAC), []byte(wantMAC)) != 1 {
				return errors.New("encrypted client token fingerprint does not match")
			}
		}
		if name == "allowed IPs" {
			var ips []string
			if err := json.Unmarshal([]byte(plain), &ips); err != nil {
				return fmt.Errorf("decode allowed IPs: %w", err)
			}
			if ips == nil {
				return errors.New("decode allowed IPs: expected a JSON string array")
			}
		}
	}
	return nil
}

// prepareClient applies the stored-toggle rule and packs a client.
func (db *DB) prepareClient(c Client) (Client, []byte, error) {
	if c.ServiceSuspended && !c.Enabled {
		c.Enabled = c.StoredEnabled
	}
	c.StoredEnabled = c.Enabled
	if c.UUID == "" {
		if c.ID != "" && c.Token != "" {
			c.UUID = db.generateDeterministicUUID(c.ID, c.Token)
		} else {
			c.UUID = GenerateUUID()
		}
	}
	data, err := db.packClient(c)
	return c, data, err
}

// mergeUnknownClientFields preserves unknown keys of a stored
// client record in its replacement encoding.
func mergeUnknownClientFields(data, existingRaw []byte) []byte {
	if existingRaw == nil {
		return data
	}
	var packedObj map[string]json.RawMessage
	if err := json.Unmarshal(data, &packedObj); err != nil {
		return data
	}
	known := knownJSONKeys(encClient{})
	var oldObj map[string]json.RawMessage
	if err := json.Unmarshal(existingRaw, &oldObj); err != nil {
		return data
	}
	changed := false
	for k, v := range oldObj {
		if known[k] {
			continue
		}
		if _, present := packedObj[k]; !present {
			packedObj[k] = v
			changed = true
		}
	}
	if !changed {
		return data
	}
	merged, err := json.Marshal(packedObj)
	if err != nil {
		return data
	}
	return merged
}

type clientHeader struct {
	UUID     string `json:"uuid"`
	Token    string `json:"token"`
	TokenMAC string `json:"token_mac"`
}

// SaveClient stores or updates a client with transparent AES-256-GCM encryption.
func (db *DB) SaveClient(c Client) error {
	// A suspended reseller's user reads Enabled=false (effective)
	// with the operator toggle in StoredEnabled. Saving that copy
	// back unchanged must not persist the suspension as a disable:
	// data is kept and the user returns on charge. An explicit
	// Enabled=true on such a copy is a deliberate enable/renew and
	// is stored as-is.
	c, data, err := db.prepareClient(c)
	if err != nil {
		return err
	}
	// Token/UUID uniqueness and unknown-field preservation inside
	// the write transaction: concurrent creates cannot both land
	// one identity, a newer record's extra fields survive, and an
	// unreadable existing record is never silently overwritten.
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return errors.New("clients bucket is missing")
		}
		wantMAC := ""
		if db.cipher != nil && c.Token != "" {
			wantMAC = db.cipher.BlindIndex(c.Token)
		}
		var existingRaw []byte
		if err := b.ForEach(func(k, v []byte) error {
			var enc clientHeader
			if err := json.Unmarshal(v, &enc); err != nil {
				if string(k) == c.ID {
					return fmt.Errorf("refusing to overwrite unreadable client %q: %w", c.ID, err)
				}
				return fmt.Errorf("existing client %q unreadable: %w", k, err)
			}
			if string(k) == c.ID {
				existingRaw = append([]byte(nil), v...)
				return nil
			}
			if c.Token != "" && (enc.Token == c.Token || (wantMAC != "" && enc.TokenMAC == wantMAC)) {
				return ErrDuplicateClientToken
			}
			if c.UUID != "" && enc.UUID == c.UUID {
				return ErrDuplicateClientUUID
			}
			return nil
		}); err != nil {
			return err
		}
		return b.Put([]byte(c.ID), mergeUnknownClientFields(data, existingRaw))
	})
}

// ReplaceClients saves a whole client set and deletes removed ids
// in ONE transaction (node config sync): a failure anywhere leaves
// the previous set exactly as it was, instead of a half-applied
// snapshot serving a mix of old and new subscribers.
func (db *DB) ReplaceClients(save []Client, deleteIDs []string) error {
	type prepared struct {
		client Client
		data   []byte
	}
	batch := make([]prepared, 0, len(save))
	seenIDs := map[string]bool{}
	seenTokens := map[string]bool{}
	seenUUIDs := map[string]bool{}
	for _, c := range save {
		if c.ID == "" || seenIDs[c.ID] {
			return fmt.Errorf("duplicate or empty client id %q in batch", c.ID)
		}
		seenIDs[c.ID] = true
		pc, data, err := db.prepareClient(c)
		if err != nil {
			return err
		}
		if pc.Token != "" {
			if seenTokens[pc.Token] {
				return ErrDuplicateClientToken
			}
			seenTokens[pc.Token] = true
		}
		if pc.UUID != "" {
			if seenUUIDs[pc.UUID] {
				return ErrDuplicateClientUUID
			}
			seenUUIDs[pc.UUID] = true
		}
		batch = append(batch, prepared{pc, data})
	}
	deleting := map[string]bool{}
	for _, id := range deleteIDs {
		if !seenIDs[id] {
			deleting[id] = true
		}
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return errors.New("clients bucket is missing")
		}
		wantMACs := map[string]bool{}
		if db.cipher != nil {
			for _, item := range batch {
				if item.client.Token != "" {
					wantMACs[db.cipher.BlindIndex(item.client.Token)] = true
				}
			}
		}
		existingRaw := map[string][]byte{}
		if err := b.ForEach(func(k, v []byte) error {
			id := string(k)
			if deleting[id] {
				return nil
			}
			var enc clientHeader
			if err := json.Unmarshal(v, &enc); err != nil {
				return fmt.Errorf("existing client %q unreadable: %w", k, err)
			}
			if seenIDs[id] {
				existingRaw[id] = append([]byte(nil), v...)
				return nil
			}
			if enc.Token != "" && seenTokens[enc.Token] {
				return ErrDuplicateClientToken
			}
			if enc.TokenMAC != "" && wantMACs[enc.TokenMAC] {
				return ErrDuplicateClientToken
			}
			if enc.UUID != "" && seenUUIDs[enc.UUID] {
				return ErrDuplicateClientUUID
			}
			return nil
		}); err != nil {
			return err
		}
		for _, item := range batch {
			data := mergeUnknownClientFields(item.data, existingRaw[item.client.ID])
			if err := b.Put([]byte(item.client.ID), data); err != nil {
				return err
			}
		}
		for id := range deleting {
			if err := b.Delete([]byte(id)); err != nil {
				return err
			}
		}
		return nil
	})
}

// GetClient retrieves and decrypts a client by ID, with the owning
// reseller's suspension applied to Enabled (see Client.ServiceSuspended).
func (db *DB) GetClient(id string) (*Client, error) {
	client, err := db.GetClientRaw(id)
	if err != nil {
		return nil, err
	}
	db.applyServiceSuspension([]*Client{client}, time.Now().Unix())
	return client, nil
}

// GetClientRaw is GetClient without suspension applied: Enabled is
// the stored operator toggle. Billing, gateway config generation and
// the reseller's own user management read raw and apply their own
// effective-enabled rule.
func (db *DB) GetClientRaw(id string) (*Client, error) {
	var client *Client
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		data := b.Get([]byte(id))
		if data == nil {
			return ErrClientNotFound
		}
		var err error
		client, err = db.unpackClient(data)
		return err
	})
	return client, err
}

// ListClients retrieves and decrypts all clients.
//
// Initialised, not nil, for the same reason as ListPolicies: an empty subscriber
// list must encode as [] so that a caller can iterate the field unconditionally.
func (db *DB) ListClients() ([]Client, error) {
	list, err := db.ListClientsRaw()
	if err != nil {
		return list, err
	}
	ptrs := make([]*Client, len(list))
	for i := range list {
		ptrs[i] = &list[i]
	}
	db.applyServiceSuspension(ptrs, time.Now().Unix())
	return list, nil
}

// ListClientsRaw is ListClients without suspension applied.
func (db *DB) ListClientsRaw() ([]Client, error) {
	list := []Client{}
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			c, err := db.unpackClient(v)
			if err != nil {
				// Skipping silently would make a wrong master.key look like an empty
				// database, and the operator would go looking for a backup they do not
				// need. Say what happened and keep listing the rest.
				log.Printf("[DB] Could not read the stored client %q: %v", k, err)
				return nil
			}
			if c != nil {
				list = append(list, *c)
			}
			return nil
		})
	})
	return list, err
}

// ListClientBillingHeads returns only the plaintext billing
// fields of every client (id, owner, stored toggle, expiry,
// creation) without decrypting names/tokens/IPs (round 9). PAYG
// billing runs every minute and needs nothing else; decrypting
// every subscriber record for it was the sweep's main cost.
// Secret fields are empty in the result — never serve these
// records to a buyer or save them back.
func (db *DB) ListClientBillingHeads() ([]Client, error) {
	list := []Client{}
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var enc encClient
			if err := json.Unmarshal(v, &enc); err != nil {
				log.Printf("[DB] Could not read the stored client %q: %v", k, err)
				return nil
			}
			list = append(list, Client{
				ID: enc.ID, OwnerResellerID: enc.OwnerResellerID,
				NodeID: enc.NodeID, Enabled: enc.Enabled,
				StoredEnabled: enc.Enabled,
				ExpiresAt:     enc.ExpiresAt, CreatedAt: enc.CreatedAt,
				TrafficLimitGB:   enc.TrafficLimitGB,
				TrafficUsedBytes: enc.TrafficUsedBytes,
			})
			return nil
		})
	})
	return list, err
}

// FindClientByToken finds a client by subscription token.
//
// The scan never decrypts: it compares the stored lookup fingerprint against the
// fingerprint of the candidate token, computed once. Decrypting every stored
// record to locate one match made the public registration endpoint a
// CPU-exhaustion primitive, costing an AES-GCM open per stored client on every
// request — which is exactly why the sealed token carries a fingerprint at all.
// A legacy record that still holds its token in the clear is matched directly, so
// a database written by an older build keeps authenticating.
func (db *DB) FindClientByToken(token string) (*Client, error) {
	if token == "" {
		return nil, ErrClientNotFound
	}
	want := []byte(token)
	wantMAC := []byte(db.cipher.BlindIndex(token))

	var found *Client
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		return b.ForEach(func(_, v []byte) error {
			var probe struct {
				Token    string `json:"token"`
				TokenMAC string `json:"token_mac"`
			}
			if json.Unmarshal(v, &probe) != nil {
				return nil
			}
			// Constant-time compare so response timing cannot reveal how many
			// leading characters of a guessed token were correct.
			switch {
			case probe.TokenMAC != "" && len(wantMAC) > 0:
				if subtle.ConstantTimeCompare([]byte(probe.TokenMAC), wantMAC) != 1 {
					return nil
				}
			case probe.Token != "":
				if subtle.ConstantTimeCompare([]byte(probe.Token), want) != 1 {
					return nil
				}
			default:
				return nil
			}
			c, uerr := db.unpackClient(v)
			if uerr != nil {
				return uerr
			}
			found = c
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	if found == nil {
		return nil, ErrClientNotFound
	}
	db.applyServiceSuspension([]*Client{found}, time.Now().Unix())
	return found, nil
}

// FindClientByIP checks if an IP belongs to any active, non-expired client account.
func (db *DB) FindClientByIP(ip string) (*Client, bool) {
	clients, err := db.ListClients()
	if err != nil {
		return nil, false
	}
	now := time.Now()
	for _, c := range clients {
		if !c.Enabled {
			continue
		}
		if !c.ExpiresAt.IsZero() && now.After(c.ExpiresAt) {
			continue
		}
		if slices.Contains(c.AllowedIPs, ip) {
			return &c, true
		}
	}
	return nil, false
}

// findOwnerOfIP walks the accounts bucket for a record whose registered address
// is ip, belonging to a different client than excludeID. Returns whether such a
// record exists and its account name (best-effort, for the error message).
// IPOwner reports whether ip is registered to a different account
// than excludeID (panel write paths reject cross-tenant duplicates
// with it; the resolver refuses ambiguous IPs as a fence).
func (db *DB) IPOwner(ip string, excludeID string) (bool, string) {
	return db.findOwnerOfIP(ip, excludeID)
}

func (db *DB) findOwnerOfIP(ip string, excludeID string) (bool, string) {
	owner := ""
	found := false
	_ = db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return nil
		}
		return b.ForEach(func(_, data []byte) error {
			if found {
				return nil
			}
			c, err := db.unpackClient(data)
			if err != nil || c.ID == excludeID {
				return nil
			}
			// Only a LIVE subscription conflicts: a disabled or
			// expired record no longer receives service, so its old
			// address (routine under CGNAT reassignment) must not
			// block a paying subscriber from registering it.
			if !c.Enabled || (!c.ExpiresAt.IsZero() && time.Now().After(c.ExpiresAt)) {
				return nil
			}
			if c.OwnerResellerID != "" && !db.ownerServiceActive(c.OwnerResellerID, time.Now().Unix()) {
				return nil
			}
			for _, bound := range c.AllowedIPs {
				if bound == ip {
					found = true
					owner = c.Name
					return nil
				}
			}
			return nil
		})
	})
	return found, owner
}

// AddClientTraffic adds each delta to the stored usage of its account inside a
// single write transaction, and returns the deltas it could not apply so the
// caller can keep accounting for them.
//
// One transaction rather than one per account is what makes a flush affordable:
// bbolt fsyncs on commit, so persisting a thousand metered subscribers one at a
// time meant a thousand fsyncs, and quota enforcement read a stale figure for the
// whole time that took. Each record is still read inside the transaction before
// its delta is added, so a limit change or a reset that landed in the meantime is
// not clobbered by a stale copy.
//
// An account that no longer exists is dropped rather than reported: its bytes have
// nowhere to go and retrying them forever is not an operator-actionable error.
func (db *DB) AddClientTraffic(deltas map[string]uint64) (map[string]uint64, error) {
	unapplied, _, err := db.AddClientTrafficTotals(deltas)
	return unapplied, err
}

// AddClientTrafficTotals is AddClientTraffic plus the new stored
// total per applied account, so the caller can fold the flush into
// its in-memory index entry-by-entry instead of reloading (and
// re-decrypting) every client after each 30s flush (round 6).
func (db *DB) AddClientTrafficTotals(deltas map[string]uint64) (map[string]uint64, map[string]uint64, error) {
	if len(deltas) == 0 {
		return nil, nil, nil
	}

	unapplied := make(map[string]uint64)
	totals := make(map[string]uint64, len(deltas))
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return errors.New("clients bucket is missing")
		}
		for id, n := range deltas {
			if n == 0 {
				continue
			}
			raw := b.Get([]byte(id))
			if raw == nil {
				continue // deleted account
			}
			client, err := db.unpackClient(raw)
			if err != nil || client == nil {
				// Unreadable with the current master key. Hand the bytes back
				// rather than writing a record we could not fully decode.
				unapplied[id] = n
				continue
			}
			client.TrafficUsedBytes += n
			packed, err := db.packClient(*client)
			if err != nil {
				unapplied[id] = n
				continue
			}
			if err := b.Put([]byte(id), packed); err != nil {
				return err
			}
			totals[id] = client.TrafficUsedBytes
		}
		return nil
	})
	if err != nil {
		// The transaction rolled back, so nothing was written.
		return deltas, nil, err
	}
	if len(unapplied) == 0 {
		unapplied = nil
	}
	return unapplied, totals, nil
}

// DeleteClient removes a client by ID, and reports ErrClientNotFound when there was
// nothing stored under that ID.
//
// bolt's Delete is deliberately silent about a missing key — it returns nil whether it
// removed a record or found none — so a handler that only forwarded its error answered
// "deleted": true for an ID that never existed. That is wrong in a way an operator acts
// on: a reseller who mistypes an ID is told the subscriber is gone, and a script that
// deletes by a stale ID reports success while the real record stays live. The existence
// check runs inside the same write transaction as the delete, so a concurrent delete of
// the same ID cannot make both callers believe they were the one who removed it.
func (db *DB) DeleteClient(id string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b.Get([]byte(id)) == nil {
			return ErrClientNotFound
		}
		return b.Delete([]byte(id))
	})
}

// MutateClients applies fn to the STORED row of each named client
// inside ONE write transaction (round 12); fn returns true when it
// changed the row. A client deleted since the caller read it is
// skipped, never resurrected, and fields fn does not touch (a
// concurrent disable, expiry or node move) survive — the heartbeat
// usage batch used to save whole stale rows back over them.
func (db *DB) MutateClients(ids []string, fn func(*Client) bool) error {
	if len(ids) == 0 {
		return nil
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return errors.New("clients bucket is missing")
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			raw := b.Get([]byte(id))
			if raw == nil {
				continue // deleted since the caller read it
			}
			client, err := db.unpackClient(raw)
			if err != nil || client == nil {
				return fmt.Errorf("existing client %q unreadable: %w", id, err)
			}
			client.StoredEnabled = client.Enabled
			if !fn(client) {
				continue
			}
			if client.ID != id {
				return fmt.Errorf("client id mismatch in mutate")
			}
			if client.ServiceSuspended && !client.Enabled {
				client.Enabled = client.StoredEnabled
			}
			client.StoredEnabled = client.Enabled
			client.ServiceSuspended = false
			packed, err := db.packClient(*client)
			if err != nil {
				return err
			}
			if err := b.Put([]byte(id), mergeUnknownClientFields(packed, raw)); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteClientsAndEndBilling deletes the named clients and ends
// their PAYG billing segments in ONE transaction (round 12): a
// crash or disk error can no longer land between the two writes
// and erase the unbilled debt (segment left open with no client)
// or strand a live client on an ended segment (no future accrual).
// The ended segment is kept for the next bill. With requireAll a
// missing client fails the whole transaction (single delete); a
// cascade passes false and a concurrently deleted client still
// gets its segment ended.
func (db *DB) DeleteClientsAndEndBilling(ids []string, now int64, requireAll bool) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return errors.New("clients bucket is missing")
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			if b.Get([]byte(id)) == nil {
				if requireAll {
					return ErrClientNotFound
				}
			} else if err := b.Delete([]byte(id)); err != nil {
				return err
			}
			if err := db.endResellerUserBillingTx(tx, id, now); err != nil {
				return err
			}
		}
		return nil
	})
}

// encryptLegacyClientTokens seals any subscription token still stored in the
// clear, in one transaction.
//
// It runs on every open and is idempotent: a record that already carries a sealed
// token is left byte-for-byte alone. A record that cannot be resealed is also left
// alone and reported — a readable token is better than a destroyed one, and the
// read path accepts both forms — so a single bad record cannot take the resolver
// down with it.
func (db *DB) encryptLegacyClientTokens() (int, error) {
	if db.cipher == nil {
		return 0, nil
	}

	// Collect first, write second: mutating a bucket while iterating it is not
	// something bbolt promises anything about.
	var legacy [][]byte
	if err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var probe struct {
				Token    string `json:"token"`
				TokenEnc string `json:"token_enc"`
			}
			if json.Unmarshal(v, &probe) != nil {
				return nil
			}
			if probe.TokenEnc == "" && probe.Token != "" {
				// The key is only valid for the life of the transaction.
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
		b := tx.Bucket(bucketClients)
		if b == nil {
			return nil
		}
		for _, k := range legacy {
			v := b.Get(k)
			if v == nil {
				continue
			}
			var enc encClient
			if err := json.Unmarshal(v, &enc); err != nil {
				log.Printf("[DB] Could not parse the stored client %q: %v; its token stays in cleartext.", k, err)
				continue
			}
			if enc.TokenEnc != "" || enc.Token == "" {
				continue
			}

			sealed, err := db.cipher.EncryptString(enc.Token)
			if err != nil {
				log.Printf("[DB] Could not encrypt the token of client %q: %v; it stays in cleartext.", k, err)
				continue
			}
			// Pin the identity before the plaintext it was derived from disappears.
			// Nothing else in the record changes.
			if enc.UUID == "" {
				enc.UUID = db.generateDeterministicUUID(enc.ID, enc.Token)
			}
			enc.TokenEnc = sealed
			enc.TokenMAC = db.cipher.BlindIndex(enc.Token)
			enc.Token = ""

			next, err := json.Marshal(enc)
			if err != nil {
				log.Printf("[DB] Could not re-encode the stored client %q: %v; its token stays in cleartext.", k, err)
				continue
			}
			if err := b.Put(k, next); err != nil {
				return err
			}
			converted++
		}
		return nil
	})
	return converted, err
}

// ownerServiceActive loads one reseller+wallet and applies the
// stored-state service rule. A missing reseller (deleted tenant)
// means its users serve nobody.
func (db *DB) ownerServiceActive(resellerID string, now int64) bool {
	r, err := db.GetReseller(resellerID)
	if err != nil {
		return false
	}
	w, _ := db.GetResellerWallet(resellerID)
	return ResellerServiceActive(r, w, now)
}

// applyServiceSuspension folds each owner's panel state into the
// clients' effective Enabled. Resellers/wallets load once per call,
// not once per client.
func (db *DB) applyServiceSuspension(clients []*Client, now int64) {
	needs := false
	for _, c := range clients {
		if c != nil && c.OwnerResellerID != "" {
			needs = true
			break
		}
	}
	if !needs {
		return
	}
	resellers, err := db.ListResellers()
	if err != nil {
		return
	}
	wallets, _ := db.ListResellerWallets()
	byID := map[string]*Reseller{}
	for i := range resellers {
		byID[resellers[i].ID] = &resellers[i]
	}
	walletByID := map[string]*ResellerWallet{}
	for i := range wallets {
		walletByID[wallets[i].ResellerID] = &wallets[i]
	}
	for _, c := range clients {
		if c == nil || c.OwnerResellerID == "" {
			continue
		}
		c.StoredEnabled = c.Enabled
		owner := byID[c.OwnerResellerID]
		if owner == nil {
			// Orphan owner id (reseller record gone): deletion cascades
			// to clients, so this is legacy/corrupt data — serve it as
			// a master client rather than silently cutting service.
			continue
		}
		c.ServiceSuspended = false
		if !ResellerServiceActive(owner, walletByID[c.OwnerResellerID], now) {
			c.ServiceSuspended = true
			c.Enabled = false
		}
	}
}
