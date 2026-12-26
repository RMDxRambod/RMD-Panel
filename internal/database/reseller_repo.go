package database

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"

	bolt "go.etcd.io/bbolt"
)

var (
	bucketResellers        = []byte("resellers")
	bucketResellerWallets  = []byte("reseller_wallets")
	bucketResellerWalletTx = []byte("reseller_wallet_tx")
	bucketResellerUserBill = []byte("reseller_user_billing")
	bucketGateways         = []byte("gateways")
	bucketNodes            = []byte("nodes")
	bucketJoinCodes        = []byte("join_codes")
	ErrResellerNotFound    = errors.New("reseller not found")
	ErrGatewayNotFound     = errors.New("gateway not found")
	ErrLogicalNodeNotFound = errors.New("logical node not found")
	ErrJoinCodeNotFound    = errors.New("join code not found")
	ErrWalletNotFound      = errors.New("reseller wallet not found")
	ErrDuplicateUsername   = errors.New("reseller username already exists")
	ErrDuplicateTenant     = errors.New("tenant id already exists")
)

// Sealed-record helpers: same envelope as settings, so a copied
// data.db exposes neither bot tokens nor node credentials.
//
// Like SetSetting, an unreadable existing record is never silently
// overwritten and unknown fields of the existing object survive.
func (db *DB) putSealed(bucket []byte, key string, val any) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		return db.putSealedTx(tx, bucket, key, val)
	})
}

func (db *DB) getSealed(bucket []byte, key string, target any) (bool, error) {
	found := false
	err := db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		if b == nil {
			return nil
		}
		data := b.Get([]byte(key))
		if data == nil {
			return nil
		}
		found = true
		return db.decodeSetting(data, target)
	})
	return found, err
}

func (db *DB) listSealed(bucket []byte, decode func(key string, data []byte) error) error {
	return db.bolt.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		if b == nil {
			return nil
		}
		return b.ForEach(func(k, v []byte) error { return decode(string(k), v) })
	})
}

func (db *DB) deleteSealed(bucket []byte, key string) error {
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		if b == nil {
			return nil
		}
		return b.Delete([]byte(key))
	})
}

// --- resellers ---------------------------------------------------------------

func (db *DB) SaveReseller(r Reseller) error {
	return db.saveReseller(r, false)
}

// UpdateResellerIfExists is SaveReseller for mutations of an
// existing tenant (round 14): a stale snapshot held across a
// delete must never resurrect the deleted record. Creation paths
// keep SaveReseller; every edit path uses this (or MutateReseller).
func (db *DB) UpdateResellerIfExists(r Reseller) error {
	return db.saveReseller(r, true)
}

func (db *DB) saveReseller(r Reseller, requireExists bool) error {
	if r.ID == "" || r.Username == "" {
		return fmt.Errorf("reseller id and username are required")
	}
	// Username uniqueness is checked inside the SAME write
	// transaction as the put: the old list-then-put pair let two
	// concurrent creates with one username both pass.
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketResellers)
		if err != nil {
			return err
		}
		if requireExists && b.Get([]byte(r.ID)) == nil {
			return ErrResellerNotFound
		}
		if err := db.checkResellerUsernameTx(b, r.ID, r.Username); err != nil {
			return err
		}
		return db.putSealedTx(tx, bucketResellers, r.ID, r)
	})
}

func (db *DB) checkResellerUsernameTx(b *bolt.Bucket, id, username string) error {
	return b.ForEach(func(k, v []byte) error {
		if string(k) == id {
			return nil
		}
		var other Reseller
		if err := db.decodeSetting(v, &other); err != nil {
			return fmt.Errorf("existing reseller %q unreadable: %w", k, err)
		}
		if other.Username == username {
			return ErrDuplicateUsername
		}
		return nil
	})
}

// MutateReseller applies fn to the STORED reseller row inside one
// write transaction (round 14): only the fields fn touches move,
// on the freshest row, and a deleted tenant stays deleted
// (ErrResellerNotFound, nothing written). This is the reseller
// twin of MutateLogicalNode.
func (db *DB) MutateReseller(id string, fn func(*Reseller) error) error {
	if id == "" {
		return ErrResellerNotFound
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketResellers)
		if b == nil {
			return ErrResellerNotFound
		}
		data := b.Get([]byte(id))
		if data == nil {
			return ErrResellerNotFound
		}
		var r Reseller
		if err := db.decodeSetting(data, &r); err != nil {
			return err
		}
		if err := fn(&r); err != nil {
			return err
		}
		if r.ID != id || r.Username == "" {
			return fmt.Errorf("reseller id and username are required")
		}
		if err := db.checkResellerUsernameTx(b, id, r.Username); err != nil {
			return err
		}
		return db.putSealedTx(tx, bucketResellers, id, r)
	})
}

// MutateResellerAndWallet applies fn to the stored reseller row
// AND its wallet row in ONE write transaction (round 19): the
// manual-term start used to save the wallet (accumulator reset,
// unsuspended) and the reseller caps/expiry in two transactions,
// so a failure or crash between them left a fresh term on the
// wallet under the old expired caps (or the reverse on retry
// paths). A missing wallet is created empty for fn to fill; a
// missing reseller is ErrResellerNotFound and nothing is
// written. fn returning an error rolls both rows back.
func (db *DB) MutateResellerAndWallet(id string, fn func(*Reseller, *ResellerWallet) error) error {
	if id == "" {
		return ErrResellerNotFound
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketResellers)
		if b == nil {
			return ErrResellerNotFound
		}
		data := b.Get([]byte(id))
		if data == nil {
			return ErrResellerNotFound
		}
		var r Reseller
		if err := db.decodeSetting(data, &r); err != nil {
			return err
		}
		w := ResellerWallet{ResellerID: id}
		if wb := tx.Bucket(bucketResellerWallets); wb != nil {
			if wdata := wb.Get([]byte(id)); wdata != nil {
				if err := db.decodeSetting(wdata, &w); err != nil {
					return err
				}
			}
		}
		if err := fn(&r, &w); err != nil {
			return err
		}
		if r.ID != id || r.Username == "" {
			return fmt.Errorf("reseller id and username are required")
		}
		if w.ResellerID != id {
			return fmt.Errorf("wallet reseller id mismatch")
		}
		if err := db.checkResellerUsernameTx(b, id, r.Username); err != nil {
			return err
		}
		if err := db.putSealedTx(tx, bucketResellers, id, r); err != nil {
			return err
		}
		return db.putSealedTx(tx, bucketResellerWallets, id, w)
	})
}

func (db *DB) GetReseller(id string) (*Reseller, error) {
	var r Reseller
	found, err := db.getSealed(bucketResellers, id, &r)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrResellerNotFound
	}
	return &r, nil
}

func (db *DB) GetResellerByUsername(username string) (*Reseller, error) {
	all, err := db.ListResellers()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].Username == username {
			return &all[i], nil
		}
	}
	return nil, ErrResellerNotFound
}

func (db *DB) GetResellerByTelegramID(telegramID string) (*Reseller, error) {
	if telegramID == "" {
		return nil, ErrResellerNotFound
	}
	all, err := db.ListResellers()
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].TelegramUserID == telegramID {
			return &all[i], nil
		}
	}
	return nil, ErrResellerNotFound
}

func (db *DB) ListResellers() ([]Reseller, error) {
	list := []Reseller{}
	err := db.listSealed(bucketResellers, func(_ string, data []byte) error {
		var r Reseller
		if err := db.decodeSetting(data, &r); err != nil {
			return err
		}
		list = append(list, r)
		return nil
	})
	// Stable order for paging: same-second entries tie-break on id
	// so page boundaries never shuffle between requests.
	sort.Slice(list, func(i, j int) bool {
		if list[i].CreatedAt != list[j].CreatedAt {
			return list[i].CreatedAt < list[j].CreatedAt
		}
		return list[i].ID < list[j].ID
	})
	return list, err
}

// WalletTxPageDefaultLimit / Max bound one ledger page (round 15):
// the three wallet views used to return the reseller's ENTIRE
// ledger on every read, growing without bound over the panel's
// life.
const (
	WalletTxPageDefaultLimit = 200
	WalletTxPageMaxLimit     = 500
)

// ListResellerWalletTxPage returns one page of the ledger in the
// same ascending order as ListResellerWalletTx, plus the total
// and the effective offset. offset < 0 means "the latest page"
// (the default view: most recent entries, still ascending), so
// existing consumers keep seeing recent transactions without
// asking; an explicit offset pages from the oldest entry.
// Note: the bucket has no per-reseller index, so the scan is
// still O(ledger) server-side — the bound here is on the
// response size and serialisation, which is what grew unbounded.
func (db *DB) ListResellerWalletTxPage(resellerID string, limit, offset int) (page []ResellerWalletTx, total, effectiveOffset int, err error) {
	if limit <= 0 {
		limit = WalletTxPageDefaultLimit
	}
	if limit > WalletTxPageMaxLimit {
		limit = WalletTxPageMaxLimit
	}
	all, err := db.ListResellerWalletTx(resellerID)
	if err != nil {
		return nil, 0, 0, err
	}
	total = len(all)
	effectiveOffset = offset
	if effectiveOffset < 0 {
		effectiveOffset = total - limit
	}
	if effectiveOffset < 0 {
		effectiveOffset = 0
	}
	if effectiveOffset > total {
		effectiveOffset = total
	}
	end := effectiveOffset + limit
	if end > total {
		end = total
	}
	page = all[effectiveOffset:end]
	if page == nil {
		page = []ResellerWalletTx{}
	}
	return page, total, effectiveOffset, nil
}

func (db *DB) DeleteReseller(id string) error {
	return db.deleteSealed(bucketResellers, id)
}

// --- wallets -----------------------------------------------------------------

func (db *DB) SaveResellerWallet(w ResellerWallet) error {
	if w.ResellerID == "" {
		return fmt.Errorf("wallet reseller id is required")
	}
	return db.putSealed(bucketResellerWallets, w.ResellerID, w)
}

// resellerExistsTx reports whether the tenant row is present in tx.
func resellerExistsTx(tx *bolt.Tx, id string) bool {
	b := tx.Bucket(bucketResellers)
	return b != nil && b.Get([]byte(id)) != nil
}

// SaveResellerWalletIfResellerExists is the wallet save every
// mutation path uses (round 14): the existence check and the put
// share one transaction, so a wallet can never be (re)created for
// a tenant deleted mid-operation.
func (db *DB) SaveResellerWalletIfResellerExists(w ResellerWallet) error {
	if w.ResellerID == "" {
		return fmt.Errorf("wallet reseller id is required")
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		if !resellerExistsTx(tx, w.ResellerID) {
			return ErrResellerNotFound
		}
		return db.putSealedTx(tx, bucketResellerWallets, w.ResellerID, w)
	})
}

func (db *DB) GetResellerWallet(resellerID string) (*ResellerWallet, error) {
	var w ResellerWallet
	found, err := db.getSealed(bucketResellerWallets, resellerID, &w)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrWalletNotFound
	}
	return &w, nil
}

func (db *DB) ListResellerWallets() ([]ResellerWallet, error) {
	list := []ResellerWallet{}
	err := db.listSealed(bucketResellerWallets, func(_ string, data []byte) error {
		var w ResellerWallet
		if err := db.decodeSetting(data, &w); err != nil {
			return err
		}
		list = append(list, w)
		return nil
	})
	return list, err
}

func (db *DB) DeleteResellerWallet(resellerID string) error {
	return db.deleteSealed(bucketResellerWallets, resellerID)
}

// putSealedTx writes one sealed record inside an existing bolt tx.
func (db *DB) putSealedTx(tx *bolt.Tx, bucket []byte, key string, val any) error {
	b, err := tx.CreateBucketIfNotExists(bucket)
	if err != nil {
		return err
	}
	var merged json.RawMessage
	if existing := b.Get([]byte(key)); existing != nil {
		var raw json.RawMessage
		if err := db.decodeSetting(existing, &raw); err != nil {
			return fmt.Errorf("refusing to overwrite unreadable %s record %q: %w", bucket, key, err)
		}
		merged, err = mergeUnknownFields(raw, val)
		if err != nil {
			return err
		}
	} else {
		merged, err = json.Marshal(val)
		if err != nil {
			return err
		}
	}
	data, err := db.encodeSetting(merged)
	if err != nil {
		return err
	}
	return b.Put([]byte(key), data)
}

// SaveWalletWithTx persists a wallet row and its ledger row in ONE
// bolt transaction: a crash between the two writes used to leave
// the balance moved with no ledger/idempotency record, so a retry
// applied the same movement a second time. ledger may be nil.
func (db *DB) SaveWalletWithTx(w ResellerWallet, ledger *ResellerWalletTx) error {
	return db.saveWalletWithTx(w, ledger, false)
}

// SaveWalletWithTxIfResellerExists is SaveWalletWithTx with the
// tenant-existence check inside the same transaction (round 14).
func (db *DB) SaveWalletWithTxIfResellerExists(w ResellerWallet, ledger *ResellerWalletTx) error {
	return db.saveWalletWithTx(w, ledger, true)
}

func (db *DB) saveWalletWithTx(w ResellerWallet, ledger *ResellerWalletTx, requireReseller bool) error {
	if w.ResellerID == "" {
		return fmt.Errorf("wallet reseller id is required")
	}
	if ledger != nil && (ledger.ID == "" || ledger.ResellerID != w.ResellerID) {
		return fmt.Errorf("wallet tx id and matching reseller id are required")
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		if requireReseller && !resellerExistsTx(tx, w.ResellerID) {
			return ErrResellerNotFound
		}
		if err := db.putSealedTx(tx, bucketResellerWallets, w.ResellerID, w); err != nil {
			return err
		}
		if ledger != nil {
			return db.putSealedTx(tx, bucketResellerWalletTx, ledger.ID, *ledger)
		}
		return nil
	})
}

// WalletTxPair is one wallet balance + its ledger row.
type WalletTxPair struct {
	Wallet ResellerWallet
	Ledger *ResellerWalletTx
}

// SaveWalletsWithTx persists many wallet+ledger pairs in ONE
// bolt transaction (round 9): the per-minute PAYG sweep used to
// fsync once per wallet. All-or-nothing — a failed batch leaves
// every LastBilledAt un-advanced, so the next sweep re-bills the
// same period instead of double-charging.
func (db *DB) SaveWalletsWithTx(pairs []WalletTxPair) error {
	return db.saveWalletsWithTx(pairs, false)
}

// SaveWalletsWithTxIfResellersExist is the batch save with every
// tenant-existence check inside the same transaction (round 14):
// a deleted tenant's pair is skipped instead of its wallet being
// resurrected by the sweep flush, and the live tenants still save.
func (db *DB) SaveWalletsWithTxIfResellersExist(pairs []WalletTxPair) error {
	return db.saveWalletsWithTx(pairs, true)
}

func (db *DB) saveWalletsWithTx(pairs []WalletTxPair, requireResellers bool) error {
	for _, p := range pairs {
		if p.Wallet.ResellerID == "" {
			return fmt.Errorf("wallet reseller id is required")
		}
		if p.Ledger != nil && (p.Ledger.ID == "" || p.Ledger.ResellerID != p.Wallet.ResellerID) {
			return fmt.Errorf("wallet tx id and matching reseller id are required")
		}
	}
	if len(pairs) == 0 {
		return nil
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		for _, p := range pairs {
			if requireResellers && !resellerExistsTx(tx, p.Wallet.ResellerID) {
				continue // deleted tenant: never resurrect its wallet
			}
			if err := db.putSealedTx(tx, bucketResellerWallets, p.Wallet.ResellerID, p.Wallet); err != nil {
				return err
			}
			if p.Ledger != nil {
				if err := db.putSealedTx(tx, bucketResellerWalletTx, p.Ledger.ID, *p.Ledger); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func (db *DB) SaveResellerWalletTx(tx ResellerWalletTx) error {
	if tx.ID == "" || tx.ResellerID == "" {
		return fmt.Errorf("wallet tx id and reseller id are required")
	}
	return db.putSealed(bucketResellerWalletTx, tx.ID, tx)
}

func (db *DB) ListResellerWalletTx(resellerID string) ([]ResellerWalletTx, error) {
	list := []ResellerWalletTx{}
	err := db.listSealed(bucketResellerWalletTx, func(_ string, data []byte) error {
		var tx ResellerWalletTx
		if err := db.decodeSetting(data, &tx); err != nil {
			return err
		}
		if resellerID == "" || tx.ResellerID == resellerID {
			list = append(list, tx)
		}
		return nil
	})
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt < list[j].CreatedAt })
	return list, err
}

func (db *DB) DeleteResellerWalletTx(id string) error {
	return db.deleteSealed(bucketResellerWalletTx, id)
}

// GetResellerWalletTx reads one ledger row by id.
func (db *DB) GetResellerWalletTx(id string) (*ResellerWalletTx, error) {
	var tx ResellerWalletTx
	found, err := db.getSealed(bucketResellerWalletTx, id, &tx)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrWalletNotFound
	}
	return &tx, nil
}

// WalletTxByOrder finds the idempotency record for
// (reseller, order, kind). The reseller scope is part of the key:
// two resellers reusing one order id (a shared external reference,
// a bulk key) must not see each other's row as their own
// already-applied credit.
func (db *DB) WalletTxByOrder(resellerID, orderID, kind string) (*ResellerWalletTx, bool, error) {
	if orderID == "" || resellerID == "" {
		return nil, false, nil
	}
	all, err := db.ListResellerWalletTx(resellerID)
	if err != nil {
		return nil, false, err
	}
	for i := range all {
		if all[i].ResellerID == resellerID && all[i].OrderID == orderID && all[i].Kind == kind {
			return &all[i], true, nil
		}
	}
	return nil, false, nil
}

// --- user billing segments ---------------------------------------------------

func (db *DB) SaveResellerUserBilling(b ResellerUserBilling) error {
	if b.UserID == "" || b.ResellerID == "" {
		return fmt.Errorf("billing user and reseller ids are required")
	}
	return db.putSealed(bucketResellerUserBill, b.UserID, b)
}

func (db *DB) GetResellerUserBilling(userID string) (*ResellerUserBilling, error) {
	var b ResellerUserBilling
	found, err := db.getSealed(bucketResellerUserBill, userID, &b)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrResellerNotFound
	}
	return &b, nil
}

func (db *DB) ListResellerUserBilling(resellerID string) ([]ResellerUserBilling, error) {
	list := []ResellerUserBilling{}
	err := db.listSealed(bucketResellerUserBill, func(_ string, data []byte) error {
		var b ResellerUserBilling
		if err := db.decodeSetting(data, &b); err != nil {
			return err
		}
		if resellerID == "" || b.ResellerID == resellerID {
			list = append(list, b)
		}
		return nil
	})
	return list, err
}

// ListAllResellerUserBilling returns every billing segment.
func (db *DB) ListAllResellerUserBilling() ([]ResellerUserBilling, error) {
	return db.ListResellerUserBilling("")
}

// EndResellerUserBilling closes a user's PAYG accrual segment at
// now and KEEPS the row (round 11): the period up to now may not
// have been billed yet, and deleting the segment erased that debt.
// A missing or already-ended segment is a clean no-op. The prune
// pass drops ended segments once fully billed and old.
func (db *DB) EndResellerUserBilling(userID string, now int64) error {
	// Round 12: read-modify-write inside ONE transaction. The old
	// get-then-save pair could resurrect a segment a concurrent
	// delete cascade had just ended (or lose the end entirely).
	return db.bolt.Update(func(tx *bolt.Tx) error {
		return db.endResellerUserBillingTx(tx, userID, now)
	})
}

// endResellerUserBillingTx ends the open segment inside tx; a
// missing or already-ended segment is a clean no-op.
func (db *DB) endResellerUserBillingTx(tx *bolt.Tx, userID string, now int64) error {
	b := tx.Bucket(bucketResellerUserBill)
	if b == nil {
		return nil
	}
	data := b.Get([]byte(userID))
	if data == nil {
		return nil
	}
	var seg ResellerUserBilling
	if err := db.decodeSetting(data, &seg); err != nil {
		return err
	}
	if seg.EndedAt != 0 {
		return nil
	}
	seg.EndedAt = now
	return db.putSealedTx(tx, bucketResellerUserBill, userID, seg)
}

func (db *DB) DeleteResellerUserBilling(userID string) error {
	return db.deleteSealed(bucketResellerUserBill, userID)
}

// --- gateways / logical nodes / join codes -----------------------------------

func (db *DB) SaveGateway(g Gateway) error {
	if g.ID == "" {
		return fmt.Errorf("gateway id is required")
	}
	if g.ConfigVersion < 1 {
		g.ConfigVersion = 1
	}
	if g.ApprovalStatus == "" {
		g.ApprovalStatus = GatewayAwaitingJoin
	}
	return db.putSealed(bucketGateways, g.ID, g)
}

func (db *DB) GetGateway(id string) (*Gateway, error) {
	var g Gateway
	found, err := db.getSealed(bucketGateways, id, &g)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrGatewayNotFound
	}
	return &g, nil
}

func (db *DB) ListGateways() ([]Gateway, error) {
	list := []Gateway{}
	err := db.listSealed(bucketGateways, func(_ string, data []byte) error {
		var g Gateway
		if err := db.decodeSetting(data, &g); err != nil {
			return err
		}
		list = append(list, g)
		return nil
	})
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt < list[j].CreatedAt })
	return list, err
}

func (db *DB) DeleteGateway(id string) error { return db.deleteSealed(bucketGateways, id) }

func (db *DB) SaveLogicalNode(n LogicalNode) error {
	if n.ID == "" || n.GatewayID == "" || n.TenantID == "" {
		return fmt.Errorf("logical node id, gateway id and tenant id are required")
	}
	// Tenant uniqueness inside the write transaction (see
	// SaveReseller): list-then-put raced.
	return db.bolt.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketNodes)
		if err != nil {
			return err
		}
		if err := b.ForEach(func(k, v []byte) error {
			if string(k) == n.ID {
				return nil
			}
			var other LogicalNode
			if err := db.decodeSetting(v, &other); err != nil {
				return fmt.Errorf("existing logical node %q unreadable: %w", k, err)
			}
			if other.TenantID == n.TenantID {
				return ErrDuplicateTenant
			}
			return nil
		}); err != nil {
			return err
		}
		return db.putSealedTx(tx, bucketNodes, n.ID, n)
	})
}

func (db *DB) GetLogicalNode(id string) (*LogicalNode, error) {
	var n LogicalNode
	found, err := db.getSealed(bucketNodes, id, &n)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, ErrLogicalNodeNotFound
	}
	return &n, nil
}

func (db *DB) ListLogicalNodes(gatewayID string) ([]LogicalNode, error) {
	list := []LogicalNode{}
	err := db.listSealed(bucketNodes, func(_ string, data []byte) error {
		var n LogicalNode
		if err := db.decodeSetting(data, &n); err != nil {
			return err
		}
		if gatewayID == "" || n.GatewayID == gatewayID {
			list = append(list, n)
		}
		return nil
	})
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt < list[j].CreatedAt })
	return list, err
}

func (db *DB) DeleteLogicalNode(id string) error { return db.deleteSealed(bucketNodes, id) }

// MutateLogicalNode applies fn to the STORED node row inside one
// write transaction (round 12) and reports whether the row still
// exists. fn returns true when it changed the row. A heartbeat or
// an edit form holding a stale whole-row copy used to save it back
// over a concurrent delete/disable, resurrecting the node; here
// only the fields fn touches move, on the freshest row, and a
// deleted node stays deleted (found=false, nothing written).
func (db *DB) MutateLogicalNode(id string, fn func(*LogicalNode) bool) (bool, error) {
	found := false
	err := db.bolt.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketNodes)
		if b == nil {
			return nil
		}
		data := b.Get([]byte(id))
		if data == nil {
			return nil
		}
		var n LogicalNode
		if err := db.decodeSetting(data, &n); err != nil {
			return err
		}
		found = true
		if !fn(&n) {
			return nil
		}
		if n.ID != id || n.GatewayID == "" || n.TenantID == "" {
			return fmt.Errorf("logical node id, gateway id and tenant id are required")
		}
		if err := b.ForEach(func(k, v []byte) error {
			if string(k) == id {
				return nil
			}
			var other LogicalNode
			if err := db.decodeSetting(v, &other); err != nil {
				return fmt.Errorf("existing logical node %q unreadable: %w", k, err)
			}
			if other.TenantID == n.TenantID {
				return ErrDuplicateTenant
			}
			return nil
		}); err != nil {
			return err
		}
		return db.putSealedTx(tx, bucketNodes, id, n)
	})
	return found, err
}

func (db *DB) SaveJoinCode(c GatewayJoinCode) error {
	if c.ID == "" || c.GatewayID == "" || c.CodeHash == "" {
		return fmt.Errorf("join code id, gateway id and code hash are required")
	}
	return db.putSealed(bucketJoinCodes, c.ID, c)
}

func (db *DB) GetJoinCodeByHash(codeHash string) (*GatewayJoinCode, error) {
	all, err := db.ListJoinCodes("")
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].CodeHash == codeHash {
			return &all[i], nil
		}
	}
	return nil, ErrJoinCodeNotFound
}

func (db *DB) ListJoinCodes(gatewayID string) ([]GatewayJoinCode, error) {
	list := []GatewayJoinCode{}
	err := db.listSealed(bucketJoinCodes, func(_ string, data []byte) error {
		var c GatewayJoinCode
		if err := db.decodeSetting(data, &c); err != nil {
			return err
		}
		if gatewayID == "" || c.GatewayID == gatewayID {
			list = append(list, c)
		}
		return nil
	})
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt < list[j].CreatedAt })
	return list, err
}

func (db *DB) DeleteJoinCode(id string) error { return db.deleteSealed(bucketJoinCodes, id) }

// ValidateResellerBuckets proves every sealed master record decrypts
// and parses with the loaded master key, before startup migration.
// Missing buckets (pre-master databases) are fine.
func (db *DB) ValidateResellerBuckets() error {
	if db == nil || db.bolt == nil {
		return errors.New("database is not open")
	}
	checks := []struct {
		bucket []byte
		decode func(data []byte) (string, error)
	}{
		{bucketResellers, func(d []byte) (string, error) {
			var r Reseller
			err := db.decodeSetting(d, &r)
			if err == nil && (r.ID == "" || r.Username == "") {
				err = fmt.Errorf("reseller id/username empty")
			}
			if err == nil && r.NodeMode != "" && r.NodeMode != NodeModeMaster && r.NodeMode != NodeModeOwn {
				err = fmt.Errorf("reseller node_mode %q invalid", r.NodeMode)
			}
			return r.ID, err
		}},
		{bucketResellerWallets, func(d []byte) (string, error) {
			var w ResellerWallet
			err := db.decodeSetting(d, &w)
			if err == nil {
				switch w.BillingMode {
				case BillingLegacy, BillingTrial, BillingPayg, BillingManual, "":
				default:
					err = fmt.Errorf("wallet billing_mode %q invalid", w.BillingMode)
				}
			}
			if err == nil && w.BalanceMicro < 0 {
				err = fmt.Errorf("wallet balance negative")
			}
			return w.ResellerID, err
		}},
		{bucketResellerWalletTx, func(d []byte) (string, error) {
			var tx ResellerWalletTx
			err := db.decodeSetting(d, &tx)
			return tx.ID, err
		}},
		{bucketResellerUserBill, func(d []byte) (string, error) {
			var b ResellerUserBilling
			err := db.decodeSetting(d, &b)
			return b.UserID, err
		}},
		{bucketGateways, func(d []byte) (string, error) {
			var g Gateway
			err := db.decodeSetting(d, &g)
			if err == nil {
				switch g.ApprovalStatus {
				case GatewayAwaitingJoin, GatewayPendingApproval, GatewayApproved, GatewayRejected, "":
				default:
					err = fmt.Errorf("gateway approval_status %q invalid", g.ApprovalStatus)
				}
			}
			return g.ID, err
		}},
		{bucketNodes, func(d []byte) (string, error) {
			var n LogicalNode
			err := db.decodeSetting(d, &n)
			if err == nil && (n.GatewayID == "" || n.TenantID == "") {
				err = fmt.Errorf("logical node gateway/tenant empty")
			}
			return n.ID, err
		}},
		{bucketJoinCodes, func(d []byte) (string, error) {
			var c GatewayJoinCode
			err := db.decodeSetting(d, &c)
			if err == nil && c.CodeHash == "" {
				err = fmt.Errorf("join code hash empty")
			}
			return c.ID, err
		}},
	}
	for _, check := range checks {
		err := db.listSealed(check.bucket, func(key string, data []byte) error {
			id, err := check.decode(data)
			if err != nil {
				return fmt.Errorf("validate %s %q: %w", check.bucket, key, err)
			}
			if id != key {
				return fmt.Errorf("validate %s: stored id %q does not match bucket key %q", check.bucket, id, key)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	// Settings-shaped sanity: every record must be a JSON object once
	// unsealed (decodeSetting above already enforces the envelope).
	_ = json.Valid
	return nil
}

// DeleteResellerCascadeAtomic deletes a reseller and everything it
// owns in ONE bolt transaction (round 13): its clients (owned, or
// on its own gateways' nodes), their PAYG billing segments, its
// gateways with their logical nodes and join codes, its wallet
// and ledger, its sales-bot state record (cleared to
// emptySalesState under salesStateKey), dangling AllowedNodeIDs
// assignments on other resellers, and finally the reseller row.
//
// The old cascade was a sequence of independent deletes that
// pressed on after a failure and deleted the reseller row anyway:
// a mid-cascade error left a partial tenant whose record was
// gone, so the admin could not retry (the route 404s) and the
// leftovers (wallet, gateways, clients) were orphaned forever.
// Here any failure rolls the whole transaction back — the
// reseller record survives untouched and the delete is simply
// retryable. A corrupt record anywhere it must look fails the
// cascade closed rather than guessing ownership.
func (db *DB) DeleteResellerCascadeAtomic(resellerID, salesStateKey string, emptySalesState any) error {
	if resellerID == "" {
		return ErrResellerNotFound
	}
	return db.bolt.Update(func(tx *bolt.Tx) error {
		collect := func(bucket []byte, decode func(key string, data []byte) error) error {
			b := tx.Bucket(bucket)
			if b == nil {
				return nil
			}
			return b.ForEach(func(k, v []byte) error {
				return decode(string(k), v)
			})
		}
		deleteKey := func(bucket []byte, key string) error {
			b := tx.Bucket(bucket)
			if b == nil {
				return nil
			}
			return b.Delete([]byte(key))
		}

		// The reseller must exist; collect every other reseller
		// for the AllowedNodeIDs prune.
		var others []Reseller
		found := false
		if err := collect(bucketResellers, func(key string, data []byte) error {
			var r Reseller
			if err := db.decodeSetting(data, &r); err != nil {
				return fmt.Errorf("reseller %q unreadable: %w", key, err)
			}
			if key == resellerID {
				found = true
				return nil
			}
			others = append(others, r)
			return nil
		}); err != nil {
			return err
		}
		if !found {
			return ErrResellerNotFound
		}

		// Owned gateways, then their nodes and join codes.
		ownedGateways := map[string]bool{}
		if err := collect(bucketGateways, func(key string, data []byte) error {
			var g Gateway
			if err := db.decodeSetting(data, &g); err != nil {
				return fmt.Errorf("gateway %q unreadable: %w", key, err)
			}
			if g.OwnerResellerID == resellerID {
				ownedGateways[key] = true
			}
			return nil
		}); err != nil {
			return err
		}
		ownedNodes := map[string]bool{}
		if err := collect(bucketNodes, func(key string, data []byte) error {
			var n LogicalNode
			if err := db.decodeSetting(data, &n); err != nil {
				return fmt.Errorf("logical node %q unreadable: %w", key, err)
			}
			if ownedGateways[n.GatewayID] {
				ownedNodes[key] = true
			}
			return nil
		}); err != nil {
			return err
		}
		var joinCodeIDs []string
		if err := collect(bucketJoinCodes, func(key string, data []byte) error {
			var c GatewayJoinCode
			if err := db.decodeSetting(data, &c); err != nil {
				return fmt.Errorf("join code %q unreadable: %w", key, err)
			}
			if ownedGateways[c.GatewayID] {
				joinCodeIDs = append(joinCodeIDs, key)
			}
			return nil
		}); err != nil {
			return err
		}

		// Clients owned by the tenant or sitting on its nodes.
		// Only the plaintext head fields are read; a record that
		// does not parse fails closed (ownership unknowable).
		var clientIDs []string
		if err := collect(bucketClients, func(key string, data []byte) error {
			var head struct {
				OwnerResellerID string `json:"owner_reseller_id"`
				NodeID          string `json:"node_id"`
			}
			if err := json.Unmarshal(data, &head); err != nil {
				return fmt.Errorf("client %q unreadable: %w", key, err)
			}
			if head.OwnerResellerID == resellerID || ownedNodes[head.NodeID] {
				clientIDs = append(clientIDs, key)
			}
			return nil
		}); err != nil {
			return err
		}
		deletedClients := map[string]bool{}
		for _, id := range clientIDs {
			deletedClients[id] = true
		}

		// Billing segments of the deleted clients and of the
		// tenant itself die with the wallet/ledger they billed
		// into (the old cascade ended them and left orphans no
		// sweep could ever bill or prune).
		var segmentIDs []string
		if err := collect(bucketResellerUserBill, func(key string, data []byte) error {
			var seg ResellerUserBilling
			if err := db.decodeSetting(data, &seg); err != nil {
				return fmt.Errorf("billing segment %q unreadable: %w", key, err)
			}
			if seg.ResellerID == resellerID || deletedClients[key] {
				segmentIDs = append(segmentIDs, key)
			}
			return nil
		}); err != nil {
			return err
		}

		// Wallet ledger rows of the tenant.
		var txIDs []string
		if err := collect(bucketResellerWalletTx, func(key string, data []byte) error {
			var row ResellerWalletTx
			if err := db.decodeSetting(data, &row); err != nil {
				return fmt.Errorf("wallet tx %q unreadable: %w", key, err)
			}
			if row.ResellerID == resellerID {
				txIDs = append(txIDs, key)
			}
			return nil
		}); err != nil {
			return err
		}

		// Everything is collected and readable; now delete, all
		// inside this transaction.
		for _, id := range clientIDs {
			if err := deleteKey(bucketClients, id); err != nil {
				return err
			}
		}
		for _, id := range segmentIDs {
			if err := deleteKey(bucketResellerUserBill, id); err != nil {
				return err
			}
		}
		for id := range ownedNodes {
			if err := deleteKey(bucketNodes, id); err != nil {
				return err
			}
		}
		for _, id := range joinCodeIDs {
			if err := deleteKey(bucketJoinCodes, id); err != nil {
				return err
			}
		}
		for id := range ownedGateways {
			if err := deleteKey(bucketGateways, id); err != nil {
				return err
			}
		}
		for _, id := range txIDs {
			if err := deleteKey(bucketResellerWalletTx, id); err != nil {
				return err
			}
		}
		if err := deleteKey(bucketResellerWallets, resellerID); err != nil {
			return err
		}
		// Sales-bot state: cleared to the empty state the web
		// layer passes in (a leftover blob would resurrect the
		// tenant's users/orders if the id were ever reused).
		if salesStateKey != "" {
			if err := db.putSealedTx(tx, bucketSettings, salesStateKey, emptySalesState); err != nil {
				return err
			}
		}
		// Prune dangling node assignments on surviving resellers.
		for i := range others {
			kept := others[i].AllowedNodeIDs[:0:0]
			changed := false
			for _, id := range others[i].AllowedNodeIDs {
				if ownedNodes[id] {
					changed = true
					continue
				}
				kept = append(kept, id)
			}
			if !changed {
				continue
			}
			others[i].AllowedNodeIDs = kept
			if err := db.putSealedTx(tx, bucketResellers, others[i].ID, others[i]); err != nil {
				return err
			}
		}
		// The reseller row goes last; a failure anywhere above
		// rolled everything back, so it is never deleted over a
		// partial cascade.
		return deleteKey(bucketResellers, resellerID)
	})
}
