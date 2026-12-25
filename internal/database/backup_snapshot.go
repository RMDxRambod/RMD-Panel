package database

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"

	bolt "go.etcd.io/bbolt"
)

// BackupData is one consistent snapshot of everything a panel
// backup carries. SnapshotBackup reads it inside ONE bolt View
// (the old export read bucket-by-bucket, so a concurrent write
// could tear the archive: wallet from before a charge, ledger
// from after). RestoreBackup writes it inside ONE bolt Update
// (the old restore wrote record-by-record, so a failure halfway
// left a half-restored panel).
type BackupData struct {
	Clients             []Client
	Policies            []Policy
	Settings            map[string]json.RawMessage
	Resellers           []Reseller
	ResellerWallets     []ResellerWallet
	ResellerWalletTx    []ResellerWalletTx
	ResellerUserBilling []ResellerUserBilling
	Gateways            []Gateway
	LogicalNodes        []LogicalNode
	JoinCodes           []GatewayJoinCode
}

// SnapshotBackup reads the backup set atomically. settingKeys is
// the caller's allowlist; per-reseller sales_bot_state:<id> keys
// for resellers in the snapshot ride along.
func (db *DB) SnapshotBackup(settingKeys []string) (*BackupData, error) {
	out := &BackupData{Settings: map[string]json.RawMessage{}}
	err := db.bolt.View(func(tx *bolt.Tx) error {
		if b := tx.Bucket(bucketClients); b != nil {
			if err := b.ForEach(func(k, v []byte) error {
				c, err := db.unpackClient(v)
				if err != nil {
					return fmt.Errorf("backup snapshot: client %q unreadable: %w", k, err)
				}
				if c != nil {
					out.Clients = append(out.Clients, *c)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		if b := tx.Bucket(bucketPolicies); b != nil {
			if err := b.ForEach(func(k, v []byte) error {
				var p Policy
				if err := json.Unmarshal(v, &p); err != nil {
					return fmt.Errorf("backup snapshot: policy %q unreadable: %w", k, err)
				}
				out.Policies = append(out.Policies, p)
				return nil
			}); err != nil {
				return err
			}
		}
		decodeList := func(bucket []byte, fn func(data []byte) error) error {
			b := tx.Bucket(bucket)
			if b == nil {
				return nil
			}
			return b.ForEach(func(k, v []byte) error { return fn(v) })
		}
		if err := decodeList(bucketResellers, func(v []byte) error {
			var r Reseller
			if err := db.decodeSetting(v, &r); err != nil {
				return err
			}
			out.Resellers = append(out.Resellers, r)
			return nil
		}); err != nil {
			return err
		}
		if err := decodeList(bucketResellerWallets, func(v []byte) error {
			var w ResellerWallet
			if err := db.decodeSetting(v, &w); err != nil {
				return err
			}
			out.ResellerWallets = append(out.ResellerWallets, w)
			return nil
		}); err != nil {
			return err
		}
		if err := decodeList(bucketResellerWalletTx, func(v []byte) error {
			var t ResellerWalletTx
			if err := db.decodeSetting(v, &t); err != nil {
				return err
			}
			out.ResellerWalletTx = append(out.ResellerWalletTx, t)
			return nil
		}); err != nil {
			return err
		}
		if err := decodeList(bucketResellerUserBill, func(v []byte) error {
			var bl ResellerUserBilling
			if err := db.decodeSetting(v, &bl); err != nil {
				return err
			}
			out.ResellerUserBilling = append(out.ResellerUserBilling, bl)
			return nil
		}); err != nil {
			return err
		}
		if err := decodeList(bucketGateways, func(v []byte) error {
			var g Gateway
			if err := db.decodeSetting(v, &g); err != nil {
				return err
			}
			out.Gateways = append(out.Gateways, g)
			return nil
		}); err != nil {
			return err
		}
		if err := decodeList(bucketNodes, func(v []byte) error {
			var n LogicalNode
			if err := db.decodeSetting(v, &n); err != nil {
				return err
			}
			out.LogicalNodes = append(out.LogicalNodes, n)
			return nil
		}); err != nil {
			return err
		}
		if err := decodeList(bucketJoinCodes, func(v []byte) error {
			var c GatewayJoinCode
			if err := db.decodeSetting(v, &c); err != nil {
				return err
			}
			out.JoinCodes = append(out.JoinCodes, c)
			return nil
		}); err != nil {
			return err
		}
		if b := tx.Bucket(bucketSettings); b != nil {
			keys := append([]string{}, settingKeys...)
			// Every scoped bot state rides along, not only states
			// of resellers still present: a legacy/orphaned scope
			// (deleted reseller, pre-reseller bot) must not vanish
			// from the backup and then be deleted on restore.
			seenKey := map[string]bool{}
			for _, k := range keys {
				seenKey[k] = true
			}
			_ = b.ForEach(func(k, v []byte) error {
				if strings.HasPrefix(string(k), "sales_bot_state:") && !seenKey[string(k)] {
					keys = append(keys, string(k))
					seenKey[string(k)] = true
				}
				return nil
			})
			for _, key := range keys {
				data := b.Get([]byte(key))
				if data == nil {
					continue
				}
				var raw json.RawMessage
				if err := db.decodeSetting(data, &raw); err != nil {
					return fmt.Errorf("backup snapshot: setting %q unreadable: %w", key, err)
				}
				if raw != nil {
					out.Settings[key] = raw
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// BackupRestoreOptions selects which master sections the archive
// actually carries. A section absent from a legacy archive is left
// untouched (never wiped to empty); a present section — even an
// empty one — replaces its bucket. DeleteAbsentSettings is the
// complete-archive rule (schema >= 2): an allowlisted setting the
// archive does not carry was cleared before backup and is deleted,
// as are stale scoped bot states. Legacy archives never delete
// absent settings: absence there means "did not exist yet".
type BackupRestoreOptions struct {
	ReplaceResellers     bool
	ReplaceWallets       bool
	ReplaceWalletTx      bool
	ReplaceUserBilling   bool
	ReplaceGateways      bool
	ReplaceLogicalNodes  bool
	ReplaceJoinCodes     bool
	DeleteAbsentSettings bool
}

// RestoreBackup replaces the backup set in ONE transaction.
func (db *DB) RestoreBackup(data *BackupData, settingKeys []string, opts BackupRestoreOptions) error {
	// Encode everything before opening the write transaction.
	type kv struct {
		bucket []byte
		key    string
		val    []byte
	}
	var writes []kv
	addSealed := func(bucket []byte, key string, val any) error {
		enc, err := db.encodeSetting(val)
		if err != nil {
			return err
		}
		writes = append(writes, kv{bucket, key, enc})
		return nil
	}
	for _, c := range data.Clients {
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
		// An archive from before registration secrets existed (or an
		// import that never carried one) must not resurrect a buyer
		// the portal asks for a secret nobody issued: issue one as
		// part of the restore itself, inside the same transaction.
		// A secret the archive does carry is kept byte-for-byte.
		if c.RegisterSecret == "" {
			var buf [12]byte
			_, _ = rand.Read(buf[:])
			c.RegisterSecret = hex.EncodeToString(buf[:])
		}
		packed, err := db.packClient(c)
		if err != nil {
			return err
		}
		writes = append(writes, kv{bucketClients, c.ID, packed})
	}
	for _, p := range data.Policies {
		enc, err := json.Marshal(p)
		if err != nil {
			return err
		}
		writes = append(writes, kv{bucketPolicies, p.Key, enc})
	}
	if opts.ReplaceResellers {
		for _, r := range data.Resellers {
			if err := addSealed(bucketResellers, r.ID, r); err != nil {
				return err
			}
		}
	}
	if opts.ReplaceWallets {
		for _, w := range data.ResellerWallets {
			if err := addSealed(bucketResellerWallets, w.ResellerID, w); err != nil {
				return err
			}
		}
	}
	if opts.ReplaceWalletTx {
		for _, t := range data.ResellerWalletTx {
			if err := addSealed(bucketResellerWalletTx, t.ID, t); err != nil {
				return err
			}
		}
	}
	if opts.ReplaceUserBilling {
		for _, bl := range data.ResellerUserBilling {
			if err := addSealed(bucketResellerUserBill, bl.UserID, bl); err != nil {
				return err
			}
		}
	}
	if opts.ReplaceGateways {
		for _, g := range data.Gateways {
			if err := addSealed(bucketGateways, g.ID, g); err != nil {
				return err
			}
		}
	}
	if opts.ReplaceLogicalNodes {
		for _, n := range data.LogicalNodes {
			if err := addSealed(bucketNodes, n.ID, n); err != nil {
				return err
			}
		}
	}
	if opts.ReplaceJoinCodes {
		for _, c := range data.JoinCodes {
			if err := addSealed(bucketJoinCodes, c.ID, c); err != nil {
				return err
			}
		}
	}
	for key, raw := range data.Settings {
		if err := addSealed(bucketSettings, key, raw); err != nil {
			return err
		}
	}

	replaceBuckets := [][]byte{bucketClients, bucketPolicies}
	for _, section := range []struct {
		replace bool
		bucket  []byte
	}{
		{opts.ReplaceResellers, bucketResellers},
		{opts.ReplaceWallets, bucketResellerWallets},
		{opts.ReplaceWalletTx, bucketResellerWalletTx},
		{opts.ReplaceUserBilling, bucketResellerUserBill},
		{opts.ReplaceGateways, bucketGateways},
		{opts.ReplaceLogicalNodes, bucketNodes},
		{opts.ReplaceJoinCodes, bucketJoinCodes},
	} {
		if section.replace {
			replaceBuckets = append(replaceBuckets, section.bucket)
		}
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		for _, bucket := range replaceBuckets {
			if err := tx.DeleteBucket(bucket); err != nil && err != bolt.ErrBucketNotFound {
				return err
			}
			if _, err := tx.CreateBucket(bucket); err != nil {
				return err
			}
		}
		settingsBucket, err := tx.CreateBucketIfNotExists(bucketSettings)
		if err != nil {
			return err
		}
		// Complete archives only: absent allowlisted settings and
		// stale scoped states die. Legacy archives keep them.
		if opts.DeleteAbsentSettings {
			for _, key := range settingKeys {
				if _, ok := data.Settings[key]; !ok {
					if err := settingsBucket.Delete([]byte(key)); err != nil {
						return err
					}
				}
			}
			var staleScoped [][]byte
			_ = settingsBucket.ForEach(func(k, v []byte) error {
				if strings.HasPrefix(string(k), "sales_bot_state:") {
					if _, ok := data.Settings[string(k)]; !ok {
						staleScoped = append(staleScoped, append([]byte(nil), k...))
					}
				}
				return nil
			})
			for _, k := range staleScoped {
				if err := settingsBucket.Delete(k); err != nil {
					return err
				}
			}
		}
		for _, w := range writes {
			b := tx.Bucket(w.bucket)
			if b == nil {
				return fmt.Errorf("backup restore: bucket %s missing", w.bucket)
			}
			if err := b.Put([]byte(w.key), w.val); err != nil {
				return err
			}
		}
		return nil
	})
}
