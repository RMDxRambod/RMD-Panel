package database

import (
	"encoding/json"
	"net"
	"strings"

	bolt "go.etcd.io/bbolt"
)

// Round 8 heartbeat lightening, database side.
//
// The node heartbeat used to decrypt EVERY client record on every
// ping: once to find the handful the node reported usage for, and
// once to build the IP-owner map for the duplicate-binding check.
// AllowedIPs are sealed, so the owner check could not be answered
// from the stored bytes at all.
//
// Now each record also carries AllowedIPMACs — blind indexes of its
// bound addresses, exactly like TokenMAC — so ownership is a MAC
// comparison over the raw records with no decryption, and reported
// clients are point-read by id. Legacy records without MACs are
// decrypted once, answered from, and backfilled in place (unknown
// fields preserved), so the decrypt-all path dies after the first
// heartbeat that touches them.

// canonicalIPString is the form MACs and comparisons key on.
func canonicalIPString(raw string) string {
	raw = strings.TrimSpace(raw)
	if ip := net.ParseIP(raw); ip != nil {
		return ip.String()
	}
	return raw
}

func (db *DB) ipMAC(ip string) string {
	if db == nil || db.cipher == nil {
		return ""
	}
	return db.cipher.BlindIndex("allowed-ip:" + canonicalIPString(ip))
}

func (db *DB) ipMACs(ips []string) []string {
	out := make([]string, 0, len(ips))
	seen := map[string]bool{}
	for _, ip := range ips {
		if strings.TrimSpace(ip) == "" {
			continue
		}
		mac := db.ipMAC(ip)
		if mac == "" || seen[mac] {
			continue
		}
		seen[mac] = true
		out = append(out, mac)
	}
	return out
}

// GetClientsRawByIDs point-reads the named clients in one View.
// Missing ids are simply absent from the result.
func (db *DB) GetClientsRawByIDs(ids []string) (map[string]*Client, error) {
	out := make(map[string]*Client, len(ids))
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return nil
		}
		seen := map[string]bool{}
		for _, id := range ids {
			if id == "" || seen[id] {
				continue
			}
			seen[id] = true
			data := b.Get([]byte(id))
			if data == nil {
				continue
			}
			c, err := db.unpackClient(data)
			if err != nil {
				return err
			}
			out[id] = c
		}
		return nil
	})
	return out, err
}

// ClientIPOwners answers, for each candidate address, which client
// (if any) it is bound to — without decrypting records that carry
// IP MACs. Keys are the candidates as passed; values are client ids.
func (db *DB) ClientIPOwners(candidates []string) (map[string]string, error) {
	want := map[string]string{} // mac -> candidate
	for _, ip := range candidates {
		if strings.TrimSpace(ip) == "" {
			continue
		}
		if mac := db.ipMAC(ip); mac != "" {
			want[mac] = ip
		}
	}
	owners := map[string]string{}
	if len(want) == 0 {
		return owners, nil
	}
	type legacy struct {
		id   string
		data []byte
		ips  []string
	}
	var backfill []legacy
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error {
			var probe struct {
				ID            string   `json:"id"`
				AllowedIPEnc  string   `json:"allowed_ip_enc"`
				AllowedIPMACs []string `json:"allowed_ip_macs"`
			}
			if json.Unmarshal(v, &probe) != nil {
				return nil
			}
			id := probe.ID
			if id == "" {
				id = string(k)
			}
			if len(probe.AllowedIPMACs) > 0 {
				for _, mac := range probe.AllowedIPMACs {
					if cand, ok := want[mac]; ok {
						if _, taken := owners[cand]; !taken {
							owners[cand] = id
						}
					}
				}
				return nil
			}
			// Legacy record: decrypt only its IP list, answer from
			// it, and queue the MAC backfill.
			var ips []string
			if probe.AllowedIPEnc != "" && db.cipher != nil {
				if plain, err := db.cipher.DecryptString(probe.AllowedIPEnc); err == nil {
					_ = json.Unmarshal([]byte(plain), &ips)
				}
			}
			for _, ip := range ips {
				if cand, ok := want[db.ipMAC(ip)]; ok {
					if _, taken := owners[cand]; !taken {
						owners[cand] = id
					}
				}
			}
			cp := make([]byte, len(v))
			copy(cp, v)
			backfill = append(backfill, legacy{id: string(k), data: cp, ips: ips})
			return nil
		})
	})
	if err != nil {
		return nil, err
	}
	if len(backfill) > 0 {
		// Best-effort migration: a failed backfill only means the
		// next heartbeat decrypts those IP lists again.
		_ = db.bolt.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(bucketClients)
			if b == nil {
				return nil
			}
			for _, rec := range backfill {
				cur := b.Get([]byte(rec.id))
				if cur == nil || string(cur) != string(rec.data) {
					continue // changed under us; its writer sets MACs
				}
				var fields map[string]json.RawMessage
				if json.Unmarshal(cur, &fields) != nil {
					continue
				}
				macs, err := json.Marshal(db.ipMACs(rec.ips))
				if err != nil {
					continue
				}
				fields["allowed_ip_macs"] = macs
				raw, err := json.Marshal(fields)
				if err != nil {
					continue
				}
				_ = b.Put([]byte(rec.id), raw)
			}
			return nil
		})
	}
	return owners, nil
}
