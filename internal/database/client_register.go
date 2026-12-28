package database

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

// IP registration, round 6: the whole read-check-write runs in ONE
// bbolt write transaction against the FRESHEST stored record.
//
// The old path read the client (GetClient), checked expiry /
// suspension / quota / duplicate-IP against that snapshot, then
// SaveClient wrote the whole stale record back. Every concurrent
// writer in between was silently undone:
//   - FlushTraffic (AddClientTraffic) landed, then the stale copy
//     rewrote the old TrafficUsedBytes — usage went backwards;
//   - an operator disable or a register-secret regeneration was
//     resurrected by the stale Enabled/RegisterSecret;
//   - two accounts registering the same IP both passed the
//     duplicate scan (a separate read transaction) and both saved.
//
// Inside one Update transaction none of that can interleave:
// AddClientTraffic, SaveClient and a competing registration all
// serialise on bbolt's single writer, and every check below reads
// the record as it stands at commit time. Only AllowedIPs and
// LastSeen (or the expiry disable) change; every other field is
// carried from the fresh record, never from a caller's copy.

// RegisterClientIP strictly updates/replaces the client IP (1 IP per account).
// The token lookup only resolves the account id; all checks re-run
// against the fresh record inside the write transaction.
func (db *DB) RegisterClientIP(token string, newIP string) (*Client, bool, error) {
	client, err := db.FindClientByToken(token)
	if err != nil {
		return nil, false, err
	}
	registered, already, _, err := db.registerIPTx(client.ID, "", false, newIP)
	return registered, already, err
}

// RegisterIPForClient performs the same registration for a caller that has
// already resolved the account — the service layer keeps an in-memory token
// index — so no bucket scan is needed.
func (db *DB) RegisterIPForClient(id string, newIP string) (*Client, bool, error) {
	client, already, _, err := db.registerIPTx(id, "", false, newIP)
	return client, already, err
}

// RegisterIPForClientResult is RegisterIPForClient plus the addresses
// the new bind displaced: when the device cap is full, registering a
// different IP replaces the oldest entry instead of dead-ending the
// buyer (there is no buyer-side delete-IP path any more), and the
// caller needs to say so plainly. replaced is empty when the address
// was simply added under the cap or was already registered.
func (db *DB) RegisterIPForClientResult(id string, newIP string) (*Client, bool, []string, error) {
	return db.registerIPTx(id, "", false, newIP)
}

// RegisterIPForClientSecret is RegisterIPForClient with the register
// secret verified inside the same transaction, against the fresh
// record: a secret regenerated after the caller's cached copy was
// taken must stop working immediately, not at the next cache reload.
// A mismatch answers ErrClientNotFound, indistinguishable from an
// unknown account (the portal's anti-oracle rule).
func (db *DB) RegisterIPForClientSecret(id string, secret string, newIP string) (*Client, bool, error) {
	client, already, _, err := db.registerIPTx(id, secret, true, newIP)
	return client, already, err
}

// RegisterIPForClientSecretResult is RegisterIPForClientSecret plus
// the displaced addresses, like RegisterIPForClientResult.
func (db *DB) RegisterIPForClientSecretResult(id string, secret string, newIP string) (*Client, bool, []string, error) {
	return db.registerIPTx(id, secret, true, newIP)
}

// ownerActiveTx reports (exists, serviceActive) for a reseller from
// inside an open transaction. The View-based helpers cannot run
// here (nested read transaction under the writer).
func (db *DB) ownerActiveTx(tx *bolt.Tx, resellerID string, now int64) (bool, bool) {
	rb := tx.Bucket(bucketResellers)
	if rb == nil {
		return false, false
	}
	raw := rb.Get([]byte(resellerID))
	if raw == nil {
		return false, false
	}
	var r Reseller
	if err := db.decodeSetting(raw, &r); err != nil {
		return true, false
	}
	var w *ResellerWallet
	if wb := tx.Bucket(bucketResellerWallets); wb != nil {
		if wraw := wb.Get([]byte(resellerID)); wraw != nil {
			var wallet ResellerWallet
			if err := db.decodeSetting(wraw, &wallet); err == nil {
				w = &wallet
			}
		}
	}
	return true, ResellerServiceActive(&r, w, now)
}

func (db *DB) registerIPTx(id string, secret string, checkSecret bool, newIP string) (*Client, bool, []string, error) {
	now := time.Now()
	var result *Client
	var alreadyPresent bool
	var replaced []string
	var resultErr error
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return errors.New("clients bucket is missing")
		}
		raw := b.Get([]byte(id))
		if raw == nil {
			resultErr = ErrClientNotFound
			return nil
		}
		client, err := db.unpackClient(raw)
		if err != nil {
			return err
		}
		// Effective-enabled view for the caller, mirroring
		// applyServiceSuspension: an orphan owner id serves as a
		// master client; a present-but-inactive owner suspends.
		ownerCache := map[string][2]bool{}
		ownerState := func(resellerID string) (bool, bool) {
			if v, ok := ownerCache[resellerID]; ok {
				return v[0], v[1]
			}
			exists, active := db.ownerActiveTx(tx, resellerID, now.Unix())
			ownerCache[resellerID] = [2]bool{exists, active}
			return exists, active
		}
		storedEnabled := client.Enabled
		serviceSuspended := false
		if client.OwnerResellerID != "" {
			if exists, active := ownerState(client.OwnerResellerID); exists && !active {
				serviceSuspended = true
			}
		}
		finish := func() {
			client.StoredEnabled = storedEnabled
			client.ServiceSuspended = serviceSuspended
			client.Enabled = storedEnabled && !serviceSuspended
			result = client
		}
		write := func() error {
			client.Enabled = storedEnabled
			client.StoredEnabled = storedEnabled
			client.ServiceSuspended = false
			packed, err := db.packClient(*client)
			if err != nil {
				return err
			}
			return b.Put([]byte(id), mergeUnknownClientFields(packed, raw))
		}

		// Secret first, against the fresh record, before any state
		// change (a wrong secret must not even retire an expired
		// account — that would be an oracle and a side effect).
		if checkSecret {
			if client.RegisterSecret == "" ||
				subtle.ConstantTimeCompare([]byte(client.RegisterSecret), []byte(secret)) != 1 {
				resultErr = ErrClientNotFound
				return nil
			}
		}
		if !client.ExpiresAt.IsZero() && now.After(client.ExpiresAt) {
			storedEnabled = false
			serviceSuspended = false
			if err := write(); err != nil {
				return err
			}
			finish()
			resultErr = ErrClientExpired
			return nil
		}
		// Phase B gates (Mantis C-01/C-02): refuse an operator-
		// suspended account, an owner-suspended account and an
		// account whose allowance is spent.
		if !storedEnabled || serviceSuspended {
			finish()
			resultErr = ErrClientSuspended
			return nil
		}
		if client.TrafficLimitGB > 0 &&
			uint64(client.TrafficLimitGB*1024*1024*1024) <= client.TrafficUsedBytes {
			finish()
			resultErr = ErrQuotaExceeded
			return nil
		}

		alreadyPresent = slices.Contains(client.AllowedIPs, newIP)
		// A repeat visit from the same address changes nothing
		// observable except LastSeen; do not earn a write (fsync)
		// until that value is actually stale. Round 20: an
		// over-cap list (the cap was lowered after the addresses
		// registered) still earns the write — registration is
		// where the excess gets trimmed.
		if alreadyPresent && len(client.AllowedIPs) <= effectiveMaxClients(client.MaxClients) &&
			now.Sub(client.LastSeen) < lastSeenWriteInterval {
			finish()
			return nil
		}

		// Duplicate-IP conflict (Mantis C-04), scanned inside the
		// same transaction: a competing registration for the same
		// address either committed before this scan (and is seen)
		// or commits after it (and sees this bind). Both succeeding
		// is no longer possible. Only a LIVE subscription conflicts.
		conflictOwner := ""
		scanErr := b.ForEach(func(k, data []byte) error {
			if string(k) == id || conflictOwner != "" {
				return nil
			}
			other, err := db.unpackClient(data)
			if err != nil {
				return nil
			}
			if !other.Enabled || (!other.ExpiresAt.IsZero() && now.After(other.ExpiresAt)) {
				return nil
			}
			if other.OwnerResellerID != "" {
				// Round 31: only a present-but-inactive owner
				// suspends (no conflict). An orphan owner id
				// serves as a master client (see above), so its
				// bound IP still conflicts — ignoring it let a
				// second account claim the same address.
				if exists, active := ownerState(other.OwnerResellerID); exists && !active {
					return nil
				}
			}
			if slices.Contains(other.AllowedIPs, newIP) {
				conflictOwner = other.Name
			}
			return nil
		})
		if scanErr != nil {
			return scanErr
		}
		if conflictOwner != "" {
			finish()
			resultErr = fmt.Errorf("%w: already bound to account %s", ErrDuplicateIPConflict, conflictOwner)
			return nil
		}

		// Per-account client cap: MaxClients is how many registered
		// IPs/devices the account may hold at once. 0/1 keeps the
		// legacy single-IP behaviour (a new registration replaces
		// the old one); above 1, registrations accumulate up to the
		// cap and a further new IP replaces the oldest entry.
		// Round 20: after registration the list NEVER exceeds the
		// cap — when the cap was lowered below the registered
		// count, the old code kept the whole excess (already-
		// present kept everything; a new IP replaced just one).
		oldIPs := append([]string(nil), client.AllowedIPs...)
		capIPs := effectiveMaxClients(client.MaxClients)
		switch {
		case alreadyPresent:
			client.AllowedIPs = trimAllowedIPs(client.AllowedIPs, capIPs, newIP)
		case len(client.AllowedIPs) < capIPs:
			client.AllowedIPs = append(client.AllowedIPs, newIP)
		default:
			keep := client.AllowedIPs
			if len(keep) > capIPs-1 {
				keep = keep[len(keep)-(capIPs-1):]
			}
			client.AllowedIPs = append(append([]string(nil), keep...), newIP)
		}
		for _, old := range oldIPs {
			if !slices.Contains(client.AllowedIPs, old) && !slices.Contains(replaced, old) {
				replaced = append(replaced, old)
			}
		}
		client.LastSeen = now
		if err := write(); err != nil {
			return err
		}
		finish()
		return nil
	})
	if err != nil {
		return nil, false, nil, err
	}
	if resultErr != nil {
		replaced = nil
	}
	return result, alreadyPresent, replaced, resultErr
}

// effectiveMaxClients resolves a stored MaxClients to the cap
// registration enforces: 0/1 (legacy) means a single address.
func effectiveMaxClients(maxClients int) int {
	if maxClients < 1 {
		return 1
	}
	return maxClients
}

// trimAllowedIPs cuts ips to at most cap entries, always keeping
// keep (the address that just registered) plus the newest other
// entries, in original order.
func trimAllowedIPs(ips []string, cap int, keep string) []string {
	if cap < 1 {
		cap = 1
	}
	if len(ips) <= cap {
		return ips
	}
	kept := map[string]bool{keep: true}
	for i := len(ips) - 1; i >= 0 && len(kept) < cap; i-- {
		kept[ips[i]] = true
	}
	out := make([]string, 0, cap)
	for _, ip := range ips {
		if kept[ip] {
			out = append(out, ip)
			delete(kept, ip) // duplicates collapse to one slot
		}
	}
	return out
}

// MutateClient loads the freshest record, applies fn and writes it
// back in one write transaction. Single-field mutations (disable,
// secret regeneration, traffic reset) use it instead of
// GetClient+SaveClient, whose stale whole-record write undid any
// concurrent registration/flush that landed in between.
func (db *DB) MutateClient(id string, fn func(*Client) error) (*Client, error) {
	var result *Client
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketClients)
		if b == nil {
			return errors.New("clients bucket is missing")
		}
		raw := b.Get([]byte(id))
		if raw == nil {
			return ErrClientNotFound
		}
		client, err := db.unpackClient(raw)
		if err != nil {
			return err
		}
		storedEnabled := client.Enabled
		client.StoredEnabled = storedEnabled
		if err := fn(client); err != nil {
			return err
		}
		// fn sees the stored toggle in Enabled; a service-suspended
		// copy must never persist the suspension as a disable.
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
		result = client
		return nil
	})
	if err != nil {
		return nil, err
	}
	db.applyServiceSuspension([]*Client{result}, time.Now().Unix())
	return result, nil
}
