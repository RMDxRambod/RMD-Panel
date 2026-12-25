package database

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"reflect"
	"strings"

	bolt "go.etcd.io/bbolt"
)

// CurrentSchemaVersion is the on-disk schema this build writes.
// A database stamped with a NEWER version was written by a newer
// panel: opening it here (a downgrade) would silently drop fields
// this build does not know on the next save of each record, so
// startup refuses instead. Unknown fields inside a record of the
// SAME schema are preserved on save (mergeUnknownFields), so a
// same-version round-trip never loses data either.
const CurrentSchemaVersion = 2

const schemaVersionSettingKey = "schema_version"

// storedSchemaVersion reads the stamp; absent means a pre-stamp
// database (version 0/1), which this build may open and upgrade.
func (db *DB) storedSchemaVersion() (int, bool, error) {
	present, err := db.SettingExists(schemaVersionSettingKey)
	if err != nil || !present {
		return 0, present, err
	}
	var v int
	if err := db.GetSetting(schemaVersionSettingKey, &v); err != nil {
		return 0, true, fmt.Errorf("read schema version: %w", err)
	}
	if v < 0 {
		return 0, true, fmt.Errorf("stored schema version %d is invalid", v)
	}
	return v, true, nil
}

// guardSchemaVersion refuses a downgrade open. It performs no writes.
func (db *DB) guardSchemaVersion() error {
	v, present, err := db.storedSchemaVersion()
	if err != nil {
		return err
	}
	if present && v > CurrentSchemaVersion {
		return fmt.Errorf(
			"database schema version %d is newer than this panel supports (%d); refusing to open it with an older build (downgrade would lose data) — upgrade the panel",
			v, CurrentSchemaVersion)
	}
	return nil
}

// stampSchemaVersion records the current schema after a successful
// open/migration. No-op when already current.
func (db *DB) stampSchemaVersion() error {
	v, present, err := db.storedSchemaVersion()
	if err != nil {
		return err
	}
	if present && v == CurrentSchemaVersion {
		return nil
	}
	return db.SetSetting(schemaVersionSettingKey, CurrentSchemaVersion)
}

// knownJSONKeys returns the json field names of a struct type
// (unwrapping pointers). For non-struct values it returns nil,
// meaning "no unknown-field preservation": a map/scalar save is
// authoritative for every key it carries or omits.
func knownJSONKeys(val any) map[string]bool {
	t := reflect.TypeOf(val)
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || t.Kind() != reflect.Struct {
		return nil
	}
	keys := map[string]bool{}
	var walk func(reflect.Type)
	walk = func(st reflect.Type) {
		for i := 0; i < st.NumField(); i++ {
			f := st.Field(i)
			if f.PkgPath != "" && !f.Anonymous {
				continue
			}
			tag := f.Tag.Get("json")
			name, _, _ := strings.Cut(tag, ",")
			if name == "-" {
				continue
			}
			if name == "" {
				if f.Anonymous {
					et := f.Type
					for et.Kind() == reflect.Pointer {
						et = et.Elem()
					}
					if et.Kind() == reflect.Struct {
						walk(et)
						continue
					}
				}
				name = f.Name
			}
			keys[name] = true
		}
	}
	walk(t)
	return keys
}

// mergeUnknownFields preserves keys of the existing stored JSON
// object that the new value's type does not know about (written by
// a newer same-schema build, or a future field). Known keys absent
// from the new encoding were deliberately cleared (omitempty) and
// stay cleared. existing may be nil (fresh record).
func mergeUnknownFields(existing json.RawMessage, val any) (json.RawMessage, error) {
	known := knownJSONKeys(val)
	encoded, err := json.Marshal(val)
	if err != nil {
		return nil, err
	}
	if known == nil || len(existing) == 0 {
		return encoded, nil
	}
	var oldObj, newObj map[string]json.RawMessage
	if err := json.Unmarshal(existing, &oldObj); err != nil || oldObj == nil {
		// Existing record is not an object: the caller already
		// proved it decrypts; a non-object legacy shape is
		// replaced wholesale rather than merged into nonsense.
		return encoded, nil
	}
	if err := json.Unmarshal(encoded, &newObj); err != nil || newObj == nil {
		return encoded, nil
	}
	changed := false
	for k, v := range oldObj {
		if known[k] {
			continue
		}
		if _, present := newObj[k]; !present {
			newObj[k] = v
			changed = true
		}
	}
	if !changed {
		return encoded, nil
	}
	return json.Marshal(newObj)
}

// encryptLegacySealedBuckets seals master records (resellers,
// wallets, ledger, billing, gateways, nodes, join codes) that are
// still stored in cleartext — imported or written by a build that
// predates the sealed envelope. Settings and client tokens had
// this migration; these buckets carry bot tokens and node
// credentials, so leaving them clear was the larger hole.
func (db *DB) encryptLegacySealedBuckets() (int, error) {
	if db.cipher == nil {
		return 0, nil
	}
	buckets := [][]byte{
		bucketResellers, bucketResellerWallets, bucketResellerWalletTx,
		bucketResellerUserBill, bucketGateways, bucketNodes, bucketJoinCodes,
	}
	converted := 0
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		for _, name := range buckets {
			b := tx.Bucket(name)
			if b == nil {
				continue
			}
			type kv struct{ k, v []byte }
			var legacy []kv
			if err := b.ForEach(func(k, v []byte) error {
				if !bytes.HasPrefix(v, []byte(settingEnvelopePrefix)) {
					legacy = append(legacy, kv{append([]byte(nil), k...), append([]byte(nil), v...)})
				}
				return nil
			}); err != nil {
				return err
			}
			for _, item := range legacy {
				if !json.Valid(item.v) {
					log.Printf("[DB] Stored %s record %q is cleartext and not valid JSON; left untouched for manual repair.", name, item.k)
					continue
				}
				sealed, err := db.cipher.EncryptString(string(item.v))
				if err != nil {
					log.Printf("[DB] Could not encrypt stored %s record %q: %v; it stays in cleartext.", name, item.k, err)
					continue
				}
				if err := b.Put(item.k, append([]byte(settingEnvelopePrefix), sealed...)); err != nil {
					return err
				}
				converted++
			}
		}
		return nil
	})
	return converted, err
}

// validateCrossRefs is the startup semantic check: duplicate
// identities (username, tenant, client token/UUID) are ambiguous
// and refuse startup; orphan references are reported loudly and
// left in place (the panel must still start so the operator can
// repair them, and the serving paths already fail closed for
// accounts whose owner/node is gone).
func (db *DB) validateCrossRefs() error {
	resellers, err := db.ListResellers()
	if err != nil {
		return err
	}
	resellerIDs := map[string]bool{}
	usernames := map[string]string{}
	for _, r := range resellers {
		resellerIDs[r.ID] = true
		if prev, dup := usernames[r.Username]; dup && prev != r.ID {
			return fmt.Errorf("duplicate reseller username %q (records %q and %q); refusing to start with ambiguous login identity", r.Username, prev, r.ID)
		}
		usernames[r.Username] = r.ID
		if r.MaxUsers < 0 || r.MaxUsers > 1000000 || r.PanelOfferExpiresAt < 0 ||
			r.TrafficCapBytes < 0 || r.BotTrialDays < 0 ||
			r.BotReferralPercent < 0 || r.BotReferralPercent > 100 {
			return fmt.Errorf("reseller %q has negative or out-of-range caps", r.ID)
		}
	}
	wallets, err := db.ListResellerWallets()
	if err != nil {
		return err
	}
	for _, w := range wallets {
		if !resellerIDs[w.ResellerID] {
			log.Printf("[DB] Orphan wallet for unknown reseller %q left in place; it serves nobody until repaired.", w.ResellerID)
		}
	}
	gateways, err := db.ListGateways()
	if err != nil {
		return err
	}
	gatewayIDs := map[string]bool{}
	for _, g := range gateways {
		gatewayIDs[g.ID] = true
		if g.OwnerResellerID != "" && !resellerIDs[g.OwnerResellerID] {
			log.Printf("[DB] Gateway %q belongs to unknown reseller %q; its users are not served until repaired.", g.ID, g.OwnerResellerID)
		}
		if g.UsageBytes < 0 || g.LastClientCount < 0 || g.ConfigVersion < 0 {
			return fmt.Errorf("gateway %q has negative counters", g.ID)
		}
	}
	nodes, err := db.ListLogicalNodes("")
	if err != nil {
		return err
	}
	nodeIDs := map[string]bool{}
	tenants := map[string]string{}
	for _, n := range nodes {
		nodeIDs[n.ID] = true
		if prev, dup := tenants[n.TenantID]; dup && prev != n.ID {
			return fmt.Errorf("duplicate tenant id %q (nodes %q and %q); refusing to start with ambiguous node identity", n.TenantID, prev, n.ID)
		}
		tenants[n.TenantID] = n.ID
		if !gatewayIDs[n.GatewayID] && !IsDefaultInternalGateway(n.GatewayID) {
			log.Printf("[DB] Logical node %q references unknown gateway %q; its users are not served until repaired.", n.ID, n.GatewayID)
		}
		if n.UsageBytes < 0 || n.LastClientCount < 0 {
			return fmt.Errorf("logical node %q has negative counters", n.ID)
		}
	}
	codes, err := db.ListJoinCodes("")
	if err != nil {
		return err
	}
	codeHashes := map[string]string{}
	for _, c := range codes {
		if prev, dup := codeHashes[c.CodeHash]; dup && prev != c.ID {
			return fmt.Errorf("duplicate join-code hash (records %q and %q)", prev, c.ID)
		}
		codeHashes[c.CodeHash] = c.ID
		if c.GatewayID != "" && !gatewayIDs[c.GatewayID] {
			log.Printf("[DB] Join code %q references unknown gateway %q; it cannot be redeemed.", c.ID, c.GatewayID)
		}
	}
	clients, err := db.ListClientsRaw()
	if err != nil {
		return err
	}
	tokens := map[string]string{}
	uuids := map[string]string{}
	for _, c := range clients {
		if c.Token != "" {
			if prev, dup := tokens[c.Token]; dup && prev != c.ID {
				return fmt.Errorf("duplicate client token (records %q and %q); refusing to start with ambiguous subscription identity", prev, c.ID)
			}
			tokens[c.Token] = c.ID
		}
		if c.UUID != "" {
			if prev, dup := uuids[c.UUID]; dup && prev != c.ID {
				return fmt.Errorf("duplicate client UUID (records %q and %q)", prev, c.ID)
			}
			uuids[c.UUID] = c.ID
		}
		if c.TrafficLimitGB < 0 || c.MaxClients < 0 {
			return fmt.Errorf("client %q has negative quota fields", c.ID)
		}
		if c.OwnerResellerID != "" && !resellerIDs[c.OwnerResellerID] {
			log.Printf("[DB] Client %q belongs to unknown reseller %q; it is not served until repaired.", c.ID, c.OwnerResellerID)
		}
		if c.NodeID != "" && !nodeIDs[c.NodeID] && !IsDefaultInternalNode(c.NodeID) {
			log.Printf("[DB] Client %q is assigned to unknown node %q; it is not served until repaired.", c.ID, c.NodeID)
		}
	}
	return nil
}
