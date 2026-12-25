package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/httpx"
)

// Pay-as-you-go panel billing, ported from the host panel
// (panel-host/app.py bill_reseller_wallet and friends).
//
// Money is micro-Toman so per-minute billing of an hourly price is
// exact. The fixed panel fee accrues even with zero users, but only
// while the reseller panel itself is enabled; each user accrues only
// while active (stored-enabled and not expired). Billing runs only
// while the panel has balance (or is in its free trial): once the
// balance is exhausted the panel is suspended, accrual pauses, no
// debt piles up, user data is kept, and a later charge reactivates
// the users automatically without back-billing the suspended period.
// Legacy (pre-PAYG) resellers are exempt until converted.

const paygMicro = 1000000

// paygMu serialises every wallet mutation (bill/credit/debit) so a
// scheduler tick and a payment callback cannot interleave a
// read-modify-write of the same balance.
//
// LOCK ORDER (round 4, extended round 14): salesBotMu ->
// resellerCapMu(id) -> paygMu -> gatewayMu. The reseller delete
// cascade takes salesBotMu + the tenant's cap lock + paygMu, so it
// is serialised against bot passes, panel client/cap operations
// and every wallet mutation; nothing takes an earlier lock while
// holding a later one. paygMu is OUTER, gatewayMu is INNER.
// setWalletSuspended runs under paygMu and bumps gateway configs
// (gatewayMu); nothing may take paygMu while holding gatewayMu —
// the join handler used to (gatewayMu -> gatewayConfig -> bill ->
// paygMu -> bump -> gatewayMu: a self-deadlock). Billing therefore
// happens before gatewayMu is taken / outside gatewayConfig, and
// gateway-scoped cascades settle billing before locking.
var paygMu sync.Mutex

// paygMaxAmountToman caps one credit/debit; amount*paygMicro then
// stays far inside int64.
const paygMaxAmountToman = 1000000000000

func paygAmountMicro(amountToman int64) (int64, error) {
	if amountToman < 0 || amountToman > paygMaxAmountToman {
		return 0, fmt.Errorf("مبلغ نامعتبر است")
	}
	if amountToman > math.MaxInt64/paygMicro || amountToman < math.MinInt64/paygMicro {
		return 0, fmt.Errorf("مبلغ نامعتبر است")
	}
	return amountToman * paygMicro, nil
}

const paygSettingsKey = "payg_settings"

// paygSettings is the master-admin PAYG/sell configuration.
type paygSettings struct {
	DisplayDNSPrice      int64  `json:"display_dns_price"`
	FixedHourly          int64  `json:"fixed_hourly"`
	UserHourly           int64  `json:"user_hourly"`
	MinCharge            int64  `json:"min_charge"`
	PanelMinBalance      int64  `json:"panel_min_balance"`
	PanelDefaultNodeMode string `json:"panel_default_node_mode"`
	SellMode             string `json:"sell_mode"` // both|dns|panel (master bot)
	PanelSalesCap        int    `json:"panel_sales_cap"`
}

func defaultPaygSettings() paygSettings {
	return paygSettings{
		DisplayDNSPrice: 50000, FixedHourly: 70, UserHourly: 70,
		MinCharge: 10000, PanelMinBalance: 10000,
		PanelDefaultNodeMode: database.NodeModeOwn, SellMode: "both",
	}
}

func normalizeSellMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "dns", "panel":
		return strings.ToLower(strings.TrimSpace(mode))
	}
	return "both"
}

// sellModeForScope: the master bot follows the admin's sell_mode; a
// reseller bot only ever sells DNS, never panels.
func (ws *WebServer) sellModeForScope(scope string) string {
	if scope != "" {
		return "dns"
	}
	return normalizeSellMode(ws.loadPaygSettings().SellMode)
}

func (ws *WebServer) loadPaygSettings() paygSettings {
	s := defaultPaygSettings()
	if ws.db != nil {
		var stored paygSettings
		if err := ws.db.GetSetting(paygSettingsKey, &stored); err == nil && ws.db.HasSetting(paygSettingsKey) {
			s = stored
		}
	}
	if s.MinCharge < 1 {
		s.MinCharge = 10000
	}
	if s.PanelMinBalance < 0 {
		s.PanelMinBalance = s.MinCharge
	}
	if s.FixedHourly < 0 {
		s.FixedHourly = 0
	}
	if s.UserHourly < 0 {
		s.UserHourly = 0
	}
	if s.DisplayDNSPrice < 0 {
		s.DisplayDNSPrice = 0
	}
	s.PanelDefaultNodeMode = database.NormalizeNodeMode(s.PanelDefaultNodeMode)
	s.SellMode = normalizeSellMode(s.SellMode)
	if s.PanelSalesCap < 0 {
		s.PanelSalesCap = 0
	}
	return s
}

// paygSettingsMu serialises compare-settle-save so two price
// saves cannot interleave their settles (round 13). It is OUTER
// to paygMu (the settle takes paygMu); nothing takes it while
// holding paygMu.
var paygSettingsMu sync.Mutex

func (ws *WebServer) savePaygSettings(s paygSettings) error {
	paygSettingsMu.Lock()
	defer paygSettingsMu.Unlock()
	s.PanelDefaultNodeMode = database.NormalizeNodeMode(s.PanelDefaultNodeMode)
	s.SellMode = normalizeSellMode(s.SellMode)
	// Round 13: a price change must never reprice the unbilled
	// past. Billing reads the CURRENT settings for the whole
	// LastBilledAt..now period, so saving a new FixedHourly/
	// UserHourly first charged the elapsed period at the new
	// price. Settle every wallet at the OLD price first; if the
	// settle fails the new price is not saved at all. This lives
	// in savePaygSettings itself so both save surfaces (admin
	// route and sales-panel save_payg) inherit it.
	old := ws.loadPaygSettings()
	if s.FixedHourly != old.FixedHourly || s.UserHourly != old.UserHourly {
		if _, err := ws.billAllResellerWalletsErr(time.Now().Unix()); err != nil {
			return fmt.Errorf("settling PAYG billing at the current price before saving the new price failed: %w", err)
		}
	}
	return ws.db.SetSetting(paygSettingsKey, s)
}

// defaultPanelNodeMode: the buyer never chooses the node mode; the
// master admin sets the default for new panels (safe default own).
func (ws *WebServer) defaultPanelNodeMode() string {
	return ws.loadPaygSettings().PanelDefaultNodeMode
}

func fmtMicro(micro int64) string {
	sign := ""
	if micro < 0 {
		sign = "-"
		micro = -micro
	}
	whole, frac := micro/paygMicro, micro%paygMicro
	text := fmt.Sprintf("%d", whole)
	// group thousands
	var parts []string
	for len(text) > 3 {
		parts = append([]string{text[len(text)-3:]}, parts...)
		text = text[:len(text)-3]
	}
	parts = append([]string{text}, parts...)
	text = strings.Join(parts, ",")
	if frac != 0 {
		dec := strings.TrimRight(fmt.Sprintf("%06d", frac), "0")
		if len(dec) > 2 {
			dec = dec[:2]
		}
		text += "." + dec
	}
	return sign + text
}

func (ws *WebServer) ensureResellerWallet(resellerID, mode string, now, trialEndsAt int64) (*database.ResellerWallet, error) {
	// Round 14: never create (or hand back) a wallet for a tenant
	// that no longer exists. A stale snapshot / a sweep list taken
	// before a delete used to resurrect the deleted reseller's
	// wallet here, and every later bill/credit kept it alive.
	if _, err := ws.db.GetReseller(resellerID); err != nil {
		return nil, err
	}
	w, err := ws.db.GetResellerWallet(resellerID)
	if err == nil {
		return w, nil
	}
	if !errors.Is(err, database.ErrWalletNotFound) {
		// A corrupt/unreadable wallet is not an absent one:
		// recreating it here would zero the balance and flip the
		// panel to legacy (free) service.
		return nil, err
	}
	if mode == "" {
		mode = database.BillingLegacy
	}
	w = &database.ResellerWallet{
		ResellerID: resellerID, BillingMode: mode, TrialEndsAt: trialEndsAt,
		LastBilledAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveResellerWalletIfResellerExists(*w); err != nil {
		return nil, err
	}
	return w, nil
}

func walletLedgerRow(resellerID string, amountMicro, balanceAfter int64, kind, orderID string, periodStart, periodEnd, now int64, detail string) database.ResellerWalletTx {
	if len(detail) > 200 {
		detail = detail[:200]
	}
	id := sbRandomHex(16)
	if orderID != "" {
		// Deterministic id: a retry rewrites the same ledger row
		// instead of appending a second one.
		sum := sha256.Sum256([]byte(resellerID + "|" + kind + "|" + orderID))
		id = "ord-" + hex.EncodeToString(sum[:16])
	}
	return database.ResellerWalletTx{
		ID: id, ResellerID: resellerID, AmountMicro: amountMicro,
		BalanceAfterMicro: balanceAfter, Kind: kind, OrderID: orderID,
		PeriodStart: periodStart, PeriodEnd: periodEnd, Detail: detail, CreatedAt: now,
	}
}

// walletTxSeen is the idempotency lookup: deterministic row id
// first (O(1)), full scan only as a legacy fallback for rows
// written before deterministic ids.
func (ws *WebServer) walletTxSeen(resellerID, orderID, kind string) (bool, error) {
	sum := sha256.Sum256([]byte(resellerID + "|" + kind + "|" + orderID))
	id := "ord-" + hex.EncodeToString(sum[:16])
	if _, err := ws.db.GetResellerWalletTx(id); err == nil {
		return true, nil
	} else if !errors.Is(err, database.ErrWalletNotFound) {
		return false, err
	}
	_, seen, err := ws.db.WalletTxByOrder(resellerID, orderID, kind)
	return seen, err
}

func (ws *WebServer) walletTx(resellerID string, amountMicro, balanceAfter int64, kind, orderID string, periodStart, periodEnd, now int64, detail string) error {
	return ws.db.SaveResellerWalletTx(walletLedgerRow(resellerID, amountMicro, balanceAfter, kind, orderID, periodStart, periodEnd, now, detail))
}

// saveWalletWithTx persists balance+ledger in ONE bolt transaction
// (database.SaveWalletWithTx). The old two-write version reverted
// on a ledger error, but a crash between the writes left the
// balance moved with no idempotency record: the retry then applied
// the movement again. prev is kept for signature compatibility.
func (ws *WebServer) saveWalletWithTx(prev, next *database.ResellerWallet, amountMicro int64, kind, orderID string, periodStart, periodEnd, now int64, detail string) error {
	_ = prev
	row := walletLedgerRow(next.ResellerID, amountMicro, next.BalanceMicro, kind, orderID, periodStart, periodEnd, now, detail)
	return ws.db.SaveWalletWithTxIfResellerExists(*next, &row)
}

// setWalletBillingMode changes billing mode/trial under paygMu on
// the freshest row. Callers used to read-modify-write the wallet
// outside the lock, so a concurrent bill/credit was lost (or the
// mode change was). mutate runs under the lock on the stored row.
func (ws *WebServer) setWalletBillingMode(resellerID, mode string, now, trialEndsAt int64, mutate func(*database.ResellerWallet)) error {
	paygMu.Lock()
	defer paygMu.Unlock()
	w, err := ws.ensureResellerWallet(resellerID, mode, now, trialEndsAt)
	if err != nil {
		return err
	}
	if fresh, err := ws.db.GetResellerWallet(resellerID); err == nil && fresh != nil {
		w = fresh
	}
	if mode != "" {
		w.BillingMode = mode
	}
	w.LastBilledAt = now
	w.UpdatedAt = now
	if mutate != nil {
		mutate(w)
	}
	return ws.db.SaveResellerWalletIfResellerExists(*w)
}

// setWalletSuspended flips the flag and, on a real change, bumps
// every gateway config and rebuilds the local DNS index so suspended
// users drop out of service (and return on charge) at once.
func (ws *WebServer) setWalletSuspended(w *database.ResellerWallet, suspended bool, now int64) error {
	return ws.setWalletSuspendedPre(w, suspended, now, nil)
}

// setWalletSuspendedPre is setWalletSuspended inside a deferred
// billAll batch (round 10): the flip rides the batch transaction
// instead of saving immediately. The old immediate save persisted
// the already-deducted balance and the advanced LastBilledAt while
// the usage ledger was still only in pre.pending — if the batch
// flush then failed, the charge stood with no ledger row and the
// period was never re-billed. The gateway bump/reload likewise
// waits for the successful flush (billAllResellerWallets).
func (ws *WebServer) setWalletSuspendedPre(w *database.ResellerWallet, suspended bool, now int64, pre *paygPreload) error {
	if w.Suspended == suspended {
		return nil
	}
	prev := w.Suspended
	w.Suspended = suspended
	w.UpdatedAt = now
	if pre != nil && pre.deferWrites {
		pre.flipPending = true
		pre.queueWallet(w, nil)
		return nil
	}
	if err := ws.db.SaveResellerWalletIfResellerExists(*w); err != nil {
		w.Suspended = prev
		return err
	}
	ws.bumpAllGatewayConfigs(now)
	if ws.clients != nil {
		ws.clients.Reload()
	}
	return nil
}

// queueWallet upserts one wallet (and optionally its ledger row)
// into the deferred batch: one pending entry per reseller, so a
// later flip/clock-advance in the same sweep updates the queued
// wallet instead of appending a second, staler copy. A nil ledger
// keeps any ledger already queued for that wallet.
func (pre *paygPreload) queueWallet(w *database.ResellerWallet, ledger *database.ResellerWalletTx) {
	for i := range pre.pending {
		if pre.pending[i].Wallet.ResellerID == w.ResellerID {
			pre.pending[i].Wallet = *w
			if ledger != nil {
				pre.pending[i].Ledger = ledger
			}
			return
		}
	}
	pre.pending = append(pre.pending, database.WalletTxPair{Wallet: *w, Ledger: ledger})
}

// saveWalletPre persists a wallet-only change now, or queues it
// into the deferred batch when the sweep is deferring writes
// (round 10: every write of the batch is all-or-nothing).
func (ws *WebServer) saveWalletPre(w *database.ResellerWallet, pre *paygPreload) error {
	if pre != nil && pre.deferWrites {
		pre.queueWallet(w, nil)
		return nil
	}
	return ws.db.SaveResellerWalletIfResellerExists(*w)
}

// walletResultPre returns the stored wallet, or the in-memory one
// when its write is still queued in the deferred batch (the
// stored row is pre-charge until the flush).
func (ws *WebServer) walletResultPre(w *database.ResellerWallet, pre *paygPreload) (*database.ResellerWallet, error) {
	if pre != nil && pre.deferWrites {
		return w, nil
	}
	return ws.db.GetResellerWallet(w.ResellerID)
}

// billResellerWallet accrues fixed + per-user fees up to now.
// Idempotent: LastBilledAt advances with the ledger row, so a repeat
// call for the same instant charges nothing.
func (ws *WebServer) billResellerWallet(resellerID string, now int64) (*database.ResellerWallet, error) {
	paygMu.Lock()
	defer paygMu.Unlock()
	return ws.billResellerWalletLocked(resellerID, now)
}

func (ws *WebServer) billResellerWalletLocked(resellerID string, now int64) (*database.ResellerWallet, error) {
	return ws.billResellerWalletPre(resellerID, now, nil)
}

func (ws *WebServer) billResellerWalletPre(resellerID string, now int64, pre *paygPreload) (*database.ResellerWallet, error) {
	wallet, err := ws.ensureResellerWallet(resellerID, database.BillingLegacy, now, 0)
	if err != nil {
		return nil, err
	}
	if wallet.BillingMode == database.BillingLegacy || wallet.BillingMode == "" {
		return wallet, nil
	}
	reseller, rerr := ws.db.GetReseller(resellerID)
	if rerr == nil && !reseller.Enabled {
		// Disabled panel: neither fee accrues; advance the clock so
		// re-enabling resumes from then.
		if now > wallet.LastBilledAt {
			wallet.LastBilledAt = now
			wallet.UpdatedAt = now
			if err := ws.saveWalletPre(wallet, pre); err != nil {
				return nil, err
			}
		}
		if wallet.BillingMode == database.BillingPayg && wallet.BalanceMicro <= 0 {
			if err := ws.setWalletSuspendedPre(wallet, true, now, pre); err != nil {
				return nil, err
			}
		}
		return ws.walletResultPre(wallet, pre)
	}
	start := wallet.LastBilledAt
	if start == 0 {
		start = now
	}
	if wallet.BillingMode == database.BillingTrial {
		if wallet.TrialEndsAt > now {
			return wallet, nil
		}
		// Trial over: billing starts at trial end, never before.
		if wallet.TrialEndsAt > start {
			start = wallet.TrialEndsAt
		}
		wallet.BillingMode = database.BillingPayg
		wallet.LastBilledAt = start
		wallet.UpdatedAt = now
		// Deferred in a batch sweep: the mode flip rides the same
		// transaction as the charge it enables (a later path in
		// this call queues the final wallet row).
		if err := ws.saveWalletPre(wallet, pre); err != nil {
			return nil, err
		}
	}
	if now <= start {
		if wallet.BalanceMicro <= 0 {
			if err := ws.setWalletSuspendedPre(wallet, true, now, pre); err != nil {
				return nil, err
			}
		}
		return ws.walletResultPre(wallet, pre)
	}
	if wallet.BalanceMicro <= 0 {
		// Suspended: accrual pauses, no debt piles up.
		wallet.LastBilledAt = now
		wallet.UpdatedAt = now
		if err := ws.saveWalletPre(wallet, pre); err != nil {
			return nil, err
		}
		if err := ws.setWalletSuspendedPre(wallet, true, now, pre); err != nil {
			return nil, err
		}
		return ws.walletResultPre(wallet, pre)
	}
	prices := ws.loadPaygSettings()
	segments, err := ws.activeUserSegmentsPre(resellerID, start, now, pre)
	if err != nil {
		return nil, err
	}
	// Sweep line over segment boundaries: O(S log S). The old
	// points-x-segments double loop was O(S^2) per wallet per tick.
	type boundary struct {
		at    int64
		delta int64
	}
	bounds := make([]boundary, 0, 2*len(segments)+2)
	bounds = append(bounds, boundary{start, 0}, boundary{now, 0})
	for _, seg := range segments {
		segStart, segEnd := seg[0], seg[1]
		if segStart < start {
			segStart = start
		}
		if segEnd == 0 || segEnd > now {
			segEnd = now
		}
		if segEnd <= segStart {
			continue
		}
		bounds = append(bounds, boundary{segStart, 1}, boundary{segEnd, -1})
	}
	sort.Slice(bounds, func(i, j int) bool {
		if bounds[i].at != bounds[j].at {
			return bounds[i].at < bounds[j].at
		}
		return bounds[i].delta < bounds[j].delta
	})
	totalMicro := new(big.Int)
	var userSeconds int64
	var users int64
	for i := 0; i+1 < len(bounds); i++ {
		users += bounds[i].delta
		a, b := bounds[i].at, bounds[i+1].at
		if b <= a {
			continue
		}
		userSeconds += users * (b - a)
		hourly := new(big.Int).Add(big.NewInt(prices.FixedHourly),
			new(big.Int).Mul(big.NewInt(users), big.NewInt(prices.UserHourly)))
		seg := new(big.Int).Mul(hourly, big.NewInt(paygMicro))
		seg.Mul(seg, big.NewInt(b-a))
		seg.Add(seg, big.NewInt(1800))
		seg.Quo(seg, big.NewInt(3600))
		totalMicro.Add(totalMicro, seg)
	}
	charge := wallet.BalanceMicro
	if totalMicro.IsInt64() && totalMicro.Int64() < charge {
		charge = totalMicro.Int64()
	}
	if charge > wallet.BalanceMicro {
		charge = wallet.BalanceMicro
	}
	newBalance := wallet.BalanceMicro - charge
	wallet.BalanceMicro = newBalance
	wallet.LastBilledAt = now
	wallet.UpdatedAt = now
	if charge > 0 {
		// Balance + usage ledger in one transaction. Usage rows
		// aggregate per UTC day (deterministic order id): billing
		// every minute used to append 1,440 ledger rows a day per
		// panel, unbounded. The day's row accumulates amount and
		// user-seconds; a crash/retry cannot double-charge because
		// LastBilledAt advances in the same transaction.
		day := time.Unix(now, 0).UTC().Format("2006-01-02")
		orderID := fmt.Sprintf("usage:%s:%s", resellerID, day)
		amount := -charge
		periodStart := start
		detail := fmt.Sprintf("fixed+users user_seconds=%d", userSeconds)
		sum := sha256.Sum256([]byte(resellerID + "|usage|" + orderID))
		rowID := "ord-" + hex.EncodeToString(sum[:16])
		if existing, err := ws.db.GetResellerWalletTx(rowID); err == nil && existing != nil {
			amount += existing.AmountMicro
			if existing.PeriodStart > 0 && existing.PeriodStart < periodStart {
				periodStart = existing.PeriodStart
			}
			var prevSeconds int64
			if _, err := fmt.Sscanf(existing.Detail, "fixed+users user_seconds=%d", &prevSeconds); err == nil {
				detail = fmt.Sprintf("fixed+users user_seconds=%d", prevSeconds+userSeconds)
			}
		} else if err != nil && !errors.Is(err, database.ErrWalletNotFound) {
			return nil, err
		}
		if pre != nil && pre.deferWrites {
			row := walletLedgerRow(wallet.ResellerID, amount, wallet.BalanceMicro, "usage", orderID, periodStart, now, now, detail)
			pre.queueWallet(wallet, &row)
		} else if err := ws.saveWalletWithTx(nil, wallet, amount, "usage", orderID, periodStart, now, now, detail); err != nil {
			return nil, err
		}
	} else if err := ws.saveWalletPre(wallet, pre); err != nil {
		return nil, err
	}
	// Round 10: in a batch sweep the flip is queued with the
	// charge (setWalletSuspendedPre), never saved ahead of the
	// ledger; the bump runs after the flush succeeds.
	if err := ws.setWalletSuspendedPre(wallet, newBalance <= 0, now, pre); err != nil {
		return nil, err
	}
	return ws.walletResultPre(wallet, pre)
}

// activeUserSegments returns [start,end) accrual segments (end 0 =
// open) for the reseller's users overlapping [from,to): a disabled
// user accrues nothing, an expired user stops at expiry, a deleted
// user stops at segment end, an orphaned open segment accrues
// nothing instead of forever.
// paygPreload carries the client/billing sets loaded once for a
// whole billAll sweep, grouped by reseller: billing each wallet
// used to re-list every client and billing row (O(R x C)).
type paygPreload struct {
	clientsByID       map[string]*database.Client
	clientsByReseller map[string][]*database.Client
	billingByReseller map[string][]database.ResellerUserBilling
	// Round 11: node/gateway state for the per-user fee gate.
	nodesByID    map[string]*database.LogicalNode
	gatewaysByID map[string]*database.Gateway
	// Round 9 batching: during a billAll sweep, usage-charge
	// wallet+ledger writes are deferred into pending and flushed
	// in one bolt transaction (one fsync for the sweep, not one
	// per wallet).
	deferWrites bool
	pending     []database.WalletTxPair
	// flipPending: a suspension flip is queued in pending; the
	// gateway bump + DNS reload run only after the batch flush
	// succeeds (round 10).
	flipPending bool
}

func (ws *WebServer) loadPaygPreload() (*paygPreload, error) {
	// Billing heads only: no per-client secret decryption.
	clients, err := ws.db.ListClientBillingHeads()
	if err != nil {
		return nil, err
	}
	billing, err := ws.db.ListAllResellerUserBilling()
	if err != nil {
		return nil, err
	}
	nodes, err := ws.db.ListLogicalNodes("")
	if err != nil {
		return nil, err
	}
	gateways, err := ws.db.ListGateways()
	if err != nil {
		return nil, err
	}
	pre := &paygPreload{
		clientsByID:       map[string]*database.Client{},
		clientsByReseller: map[string][]*database.Client{},
		billingByReseller: map[string][]database.ResellerUserBilling{},
		nodesByID:         map[string]*database.LogicalNode{},
		gatewaysByID:      map[string]*database.Gateway{},
	}
	for i := range nodes {
		pre.nodesByID[nodes[i].ID] = &nodes[i]
	}
	for i := range gateways {
		pre.gatewaysByID[gateways[i].ID] = &gateways[i]
	}
	for i := range clients {
		pre.clientsByID[clients[i].ID] = &clients[i]
		if clients[i].OwnerResellerID != "" {
			pre.clientsByReseller[clients[i].OwnerResellerID] = append(pre.clientsByReseller[clients[i].OwnerResellerID], &clients[i])
		}
	}
	for _, b := range billing {
		pre.billingByReseller[b.ResellerID] = append(pre.billingByReseller[b.ResellerID], b)
	}
	return pre, nil
}

func (ws *WebServer) activeUserSegments(resellerID string, from, to int64) ([][2]int64, error) {
	return ws.activeUserSegmentsPre(resellerID, from, to, nil)
}

func (ws *WebServer) activeUserSegmentsPre(resellerID string, from, to int64, pre *paygPreload) ([][2]int64, error) {
	var billing []database.ResellerUserBilling
	var clients []*database.Client
	byID := map[string]*database.Client{}
	nodesByID := map[string]*database.LogicalNode{}
	gatewaysByID := map[string]*database.Gateway{}
	if pre != nil {
		billing = pre.billingByReseller[resellerID]
		clients = pre.clientsByReseller[resellerID]
		byID = pre.clientsByID
		nodesByID = pre.nodesByID
		gatewaysByID = pre.gatewaysByID
	} else {
		var err error
		billing, err = ws.db.ListResellerUserBilling(resellerID)
		if err != nil {
			return nil, err
		}
		all, err := ws.db.ListClientBillingHeads()
		if err != nil {
			return nil, err
		}
		for i := range all {
			byID[all[i].ID] = &all[i]
			if all[i].OwnerResellerID == resellerID {
				clients = append(clients, &all[i])
			}
		}
		nodes, err := ws.db.ListLogicalNodes("")
		if err != nil {
			return nil, err
		}
		for i := range nodes {
			nodesByID[nodes[i].ID] = &nodes[i]
		}
		gateways, err := ws.db.ListGateways()
		if err != nil {
			return nil, err
		}
		for i := range gateways {
			gatewaysByID[gateways[i].ID] = &gateways[i]
		}
	}
	// Users created before billing tracking (or by paths that did not
	// track) still accrue from creation: synthesize a segment.
	seen := map[string]bool{}
	var segments [][2]int64
	add := func(segStart, segEnd int64, client *database.Client) {
		if client == nil {
			if segEnd == 0 {
				return // orphaned open segment
			}
		} else {
			if !client.Enabled {
				return
			}
			// Round 11 (host parity): no per-user fee while the
			// user's node/gateway is disabled or the gateway is not
			// approved. Toggles settle billing first (see
			// settleBillingForNodeIDs), so the enabled period before
			// the toggle is billed and the disabled period is never
			// back-billed. A dangling NodeID accrues nothing.
			// Round 12: NodeID "" is served by the default internal
			// node, so it follows THAT node's switch — it used to
			// accrue through a disabled default node. Only when no
			// default node record exists yet (legacy, ensure not
			// run) does the own engine accrue unconditionally.
			nodeID := client.NodeID
			if nodeID == "" {
				nodeID = database.DefaultInternalNodeID
			}
			if node := nodesByID[nodeID]; node != nil {
				if !node.Enabled {
					return
				}
				gw := gatewaysByID[node.GatewayID]
				if gw == nil || !gw.Enabled ||
					gw.ApprovalStatus != database.GatewayApproved {
					return
				}
			} else if client.NodeID != "" {
				return
			}
			if !client.ExpiresAt.IsZero() {
				expiry := client.ExpiresAt.Unix()
				if segEnd == 0 || expiry < segEnd {
					segEnd = expiry
				}
			}
		}
		if segEnd != 0 && segEnd <= segStart {
			return
		}
		if segStart >= to || (segEnd != 0 && segEnd <= from) {
			return
		}
		segments = append(segments, [2]int64{segStart, segEnd})
	}
	for _, b := range billing {
		seen[b.UserID] = true
		add(b.StartedAt, b.EndedAt, byID[b.UserID])
	}
	for _, c := range clients {
		if seen[c.ID] {
			continue
		}
		add(c.CreatedAt.Unix(), 0, c)
	}
	return segments, nil
}

func (ws *WebServer) billAllResellerWallets(now int64) int {
	n, _ := ws.billAllResellerWalletsErr(now)
	return n
}

// billAllResellerWalletsErr is the sweep with its failure
// surfaced: the price-change path (round 13) must know the
// settle did not land before it saves a new price over the
// unbilled period. The scheduler keeps the count-only wrapper.
func (ws *WebServer) billAllResellerWalletsErr(now int64) (int, error) {
	// Round 14: the wallet list is taken INSIDE paygMu (the delete
	// cascade holds paygMu too). Listing before the lock let a
	// delete land between list and lock, after which the sweep
	// billed — and via ensure, recreated — the deleted tenant's
	// wallet. Orphan wallets (tenant already gone) are skipped,
	// never billed back to life and never poisoning the sweep.
	paygMu.Lock()
	defer paygMu.Unlock()
	wallets, err := ws.db.ListResellerWallets()
	if err != nil {
		return 0, err
	}
	resellers, err := ws.db.ListResellers()
	if err != nil {
		return 0, err
	}
	live := map[string]bool{}
	for i := range resellers {
		live[resellers[i].ID] = true
	}
	kept := wallets[:0]
	for _, w := range wallets {
		if live[w.ResellerID] {
			kept = append(kept, w)
		}
	}
	wallets = kept
	// One grouped preload for the whole sweep (was O(R x C): every
	// wallet re-listed every client). paygMu is held across the
	// sweep so the preload cannot go stale mid-billing; individual
	// bill calls from requests queue behind it as before.
	var pre *paygPreload
	needPre := false
	for _, w := range wallets {
		if w.BillingMode != database.BillingLegacy && w.BillingMode != "" {
			needPre = true
		}
	}
	if needPre {
		loaded, err := ws.loadPaygPreload()
		if err != nil {
			return 0, err
		}
		pre = loaded
	}
	if pre != nil {
		pre.deferWrites = true
	}
	n := 0
	var firstErr error
	for _, w := range wallets {
		if w.BillingMode == database.BillingLegacy || w.BillingMode == "" {
			continue
		}
		if _, err := ws.billResellerWalletPre(w.ResellerID, now, pre); err == nil {
			n++
		} else if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		// A wallet that could not settle keeps its old
		// LastBilledAt; saving a new price now would reprice its
		// unbilled period. The deferred batch is dropped whole
		// (nothing was persisted), so a retry re-bills cleanly.
		return n, firstErr
	}
	if pre != nil && len(pre.pending) > 0 {
		if err := ws.db.SaveWalletsWithTxIfResellersExist(pre.pending); err != nil {
			// All-or-nothing (round 10): no wallet in the batch
			// was saved ahead of its ledger — balance, clock and
			// suspension flag all stay at their pre-sweep values,
			// so the next sweep re-bills this period exactly once.
			log.Printf("[PAYG] batch wallet save failed: %v", err)
			return 0, err
		}
		if pre.flipPending {
			ws.bumpAllGatewayConfigs(now)
			if ws.clients != nil {
				ws.clients.Reload()
			}
		}
	}
	ws.prunePaygLedgerLocked(now)
	return n, nil
}

var paygLastPrune int64

// prunePaygLedgerLocked bounds ledger growth: aggregated usage
// rows and fully-billed ended user segments older than ~13 months
// are dropped. Charge/order rows are kept forever (they are the
// idempotency record). Runs at most daily, under paygMu.
func (ws *WebServer) prunePaygLedgerLocked(now int64) {
	if now-paygLastPrune < 24*3600 {
		return
	}
	paygLastPrune = now
	cutoff := now - 400*24*3600
	if txs, err := ws.db.ListResellerWalletTx(""); err == nil {
		for _, tx := range txs {
			if tx.Kind == "usage" && tx.PeriodEnd > 0 && tx.PeriodEnd < cutoff {
				_ = ws.db.DeleteResellerWalletTx(tx.ID)
			}
		}
	}
	wallets, err := ws.db.ListResellerWallets()
	if err != nil {
		return
	}
	billedThrough := map[string]int64{}
	for _, w := range wallets {
		billedThrough[w.ResellerID] = w.LastBilledAt
	}
	if billing, err := ws.db.ListAllResellerUserBilling(); err == nil {
		for _, b := range billing {
			if b.EndedAt > 0 && b.EndedAt < cutoff && billedThrough[b.ResellerID] >= b.EndedAt {
				_ = ws.db.DeleteResellerUserBilling(b.UserID)
			}
		}
	}
}

// settleResellerBilling bills up to now before a state change so the
// inactive period after it is never back-billed. Round 12: the
// error is returned and callers MUST abort the toggle/edit/delete
// on it — settling silently failing and then disabling erased the
// unbilled period (the segment reads the post-toggle state).
func (ws *WebServer) settleResellerBilling(resellerID string, now int64) error {
	if resellerID == "" || ws.db == nil {
		return nil
	}
	_, err := ws.billResellerWallet(resellerID, now)
	return err
}

// settleClientBilling settles the owning reseller of one client
// before an admin/API toggle or edit of that client (round 12).
// A master-owned or missing client settles nothing.
func (ws *WebServer) settleClientBilling(clientID string, now int64) error {
	if ws.db == nil || clientID == "" {
		return nil
	}
	c, err := ws.db.GetClientRaw(clientID)
	if err != nil || c == nil {
		return nil // the mutation itself reports not-found
	}
	return ws.settleResellerBilling(c.OwnerResellerID, now)
}

// settleBillingForNodeIDs bills every reseller owning a client on
// one of the given logical nodes, up to now (round 11). Node/
// gateway enable-disable and approval toggles call this BEFORE the
// state change (and before gatewayMu: lock order paygMu ->
// gatewayMu), exactly like the host panel, so the enabled period
// is charged under the old state and the disabled/unapproved
// period after it accrues no per-user fee. includeOwnEngine also
// settles owners of NodeID "" clients (the internal default
// engine's users).
func (ws *WebServer) settleBillingForNodeIDs(nodeIDs map[string]bool, includeOwnEngine bool, now int64) error {
	if ws.db == nil || (len(nodeIDs) == 0 && !includeOwnEngine) {
		return nil
	}
	clients, err := ws.db.ListClientBillingHeads()
	if err != nil {
		return err
	}
	owners := map[string]bool{}
	for i := range clients {
		c := &clients[i]
		if c.OwnerResellerID == "" {
			continue
		}
		if nodeIDs[c.NodeID] || (includeOwnEngine && c.NodeID == "") {
			owners[c.OwnerResellerID] = true
		}
	}
	var first error
	for resellerID := range owners {
		if err := ws.settleResellerBilling(resellerID, now); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// settleBillingForGateway settles the owners on every logical node
// of one gateway (the internal gateway also covers own-engine
// clients). Call before gatewayMu is taken.
func (ws *WebServer) settleBillingForGateway(gatewayID string, now int64) error {
	if ws.db == nil || gatewayID == "" {
		return nil
	}
	nodes, err := ws.db.ListLogicalNodes(gatewayID)
	if err != nil {
		return err
	}
	nodeIDs := map[string]bool{}
	for _, n := range nodes {
		nodeIDs[n.ID] = true
	}
	includeOwn := false
	if g, err := ws.db.GetGateway(gatewayID); err == nil && g != nil && isInternalGateway(g) {
		includeOwn = true
	}
	return ws.settleBillingForNodeIDs(nodeIDs, includeOwn, now)
}

// creditResellerWallet credits a panel wallet; with an orderID the
// credit is idempotent. Returns (wallet, credited).
func (ws *WebServer) creditResellerWallet(resellerID string, amountToman int64, kind, orderID string, now int64, detail string) (*database.ResellerWallet, bool, error) {
	paygMu.Lock()
	defer paygMu.Unlock()
	return ws.creditResellerWalletLocked(resellerID, amountToman, kind, orderID, now, detail)
}

func (ws *WebServer) creditResellerWalletLocked(resellerID string, amountToman int64, kind, orderID string, now int64, detail string) (*database.ResellerWallet, bool, error) {
	if kind == "" {
		kind = "charge"
	}
	amount, err := paygAmountMicro(amountToman)
	if err != nil {
		return nil, false, err
	}
	if amount <= 0 {
		w, err := ws.ensureResellerWallet(resellerID, database.BillingLegacy, now, 0)
		return w, false, err
	}
	if _, err := ws.ensureResellerWallet(resellerID, database.BillingLegacy, now, 0); err != nil {
		return nil, false, err
	}
	// Settle usage first so a charge after suspension is not eaten
	// by the suspended period, then credit.
	wallet, err := ws.billResellerWalletLocked(resellerID, now)
	if err != nil {
		return nil, false, err
	}
	if orderID != "" {
		if seen, err := ws.walletTxSeen(resellerID, orderID, kind); err != nil {
			return nil, false, err
		} else if seen {
			// Already credited; still repair a suspension flip
			// that failed on the first attempt.
			if wallet.BalanceMicro > 0 && !(wallet.BillingMode == database.BillingTrial && wallet.TrialEndsAt > now) {
				if err := ws.setWalletSuspended(wallet, false, now); err != nil {
					return nil, false, err
				}
			}
			return wallet, false, nil
		}
	}
	if wallet.BalanceMicro > math.MaxInt64-amount {
		return nil, false, fmt.Errorf("مبلغ نامعتبر است")
	}
	balance := wallet.BalanceMicro + amount
	mode := wallet.BillingMode
	if mode == database.BillingLegacy || mode == "" {
		mode = database.BillingPayg
	}
	prev := *wallet
	wallet.BalanceMicro = balance
	wallet.BillingMode = mode
	wallet.LastBilledAt = now
	wallet.UpdatedAt = now
	if err := ws.saveWalletWithTx(&prev, wallet, amount, kind, orderID, 0, 0, now, detail); err != nil {
		return nil, false, err
	}
	if !(mode == database.BillingTrial && wallet.TrialEndsAt > now) {
		if err := ws.setWalletSuspended(wallet, false, now); err != nil {
			return nil, false, err
		}
	}
	w, err := ws.db.GetResellerWallet(resellerID)
	if err != nil {
		return nil, false, err
	}
	// Wallet charge webhook for the main money movements.
	ws.emitPublicEvent("wallet.charged", map[string]any{
		"reseller_id": resellerID, "amount_toman": amountToman,
		"balance_micro": w.BalanceMicro, "kind": kind, "order_id": orderID,
	})
	return w, true, nil
}

// debitResellerWallet debits a panel wallet; never goes negative.
func (ws *WebServer) debitResellerWallet(resellerID string, amountToman int64, kind, orderID string, now int64, detail string) (*database.ResellerWallet, bool, error) {
	paygMu.Lock()
	defer paygMu.Unlock()
	if kind == "" {
		kind = "manual"
	}
	amount, err := paygAmountMicro(amountToman)
	if err != nil {
		return nil, false, err
	}
	if amount <= 0 {
		w, err := ws.db.GetResellerWallet(resellerID)
		return w, false, err
	}
	wallet, err := ws.billResellerWalletLocked(resellerID, now)
	if err != nil {
		return nil, false, err
	}
	if orderID != "" {
		if seen, err := ws.walletTxSeen(resellerID, orderID, kind); err != nil {
			return nil, false, err
		} else if seen {
			if wallet.BalanceMicro == 0 && wallet.BillingMode == database.BillingPayg {
				if err := ws.setWalletSuspended(wallet, true, now); err != nil {
					return nil, false, err
				}
			}
			return wallet, false, nil
		}
	}
	balance := wallet.BalanceMicro - amount
	if balance < 0 {
		return wallet, false, fmt.Errorf("موجودی کیف پول پنل برای کسر کافی نیست")
	}
	prev := *wallet
	wallet.BalanceMicro = balance
	wallet.UpdatedAt = now
	if err := ws.saveWalletWithTx(&prev, wallet, -amount, kind, orderID, 0, 0, now, detail); err != nil {
		return nil, false, err
	}
	if balance == 0 && wallet.BillingMode == database.BillingPayg {
		if err := ws.setWalletSuspended(wallet, true, now); err != nil {
			return nil, false, err
		}
	}
	w, err := ws.db.GetResellerWallet(resellerID)
	return w, true, err
}

// resellerWalletState bills (optionally) and reports service state.
func (ws *WebServer) resellerWalletState(reseller *database.Reseller, now int64, bill bool) (*database.ResellerWallet, bool) {
	if reseller == nil {
		return nil, false
	}
	wallet, err := ws.ensureResellerWallet(reseller.ID, database.BillingLegacy, now, 0)
	if err != nil {
		return nil, false
	}
	if bill {
		if w, err := ws.billResellerWallet(reseller.ID, now); err == nil {
			wallet = w
		}
	}
	return wallet, database.ResellerServiceActive(reseller, wallet, now)
}

func (ws *WebServer) trackResellerUserBilling(userID, resellerID string, now int64) {
	_ = ws.trackResellerUserBillingErr(userID, resellerID, now)
}

// trackResellerUserBillingErr is trackResellerUserBilling with the
// save errors surfaced, for callers that must compensate (delete a
// just-provisioned client) instead of leaving an untracked user.
func (ws *WebServer) trackResellerUserBillingErr(userID, resellerID string, now int64) error {
	if resellerID == "" {
		return nil
	}
	if _, err := ws.ensureResellerWallet(resellerID, database.BillingLegacy, now, 0); err != nil {
		return err
	}
	if _, err := ws.db.GetResellerUserBilling(userID); err == nil {
		return nil
	} else if !errors.Is(err, database.ErrResellerNotFound) {
		return err
	}
	return ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: userID, ResellerID: resellerID, StartedAt: now,
	})
}

func (ws *WebServer) endResellerUserBilling(userID string, now int64) {
	_ = ws.endResellerUserBillingErr(userID, now)
}

// endResellerUserBillingErr is endResellerUserBilling with save
// errors surfaced, for delete cascades that must not report
// deleted:true over a half-finished cascade. A missing billing
// record is not an error (nothing to end).
func (ws *WebServer) endResellerUserBillingErr(userID string, now int64) error {
	// No inline bill: this runs inside gatewayMu-held cascades and
	// billing takes paygMu (lock order paygMu -> gatewayMu). The
	// segment end caps accrual at now; the minute scheduler (and
	// the next heartbeat/join settlement) bills the final period.
	// Round 11: the ended segment is kept, never deleted here.
	return ws.db.EndResellerUserBilling(userID, now)
}

// runPaygScheduler bills every non-legacy wallet each minute beside
// the sales-bot scheduler, so an exhausted panel suspends (and its
// users drop from DNS/node configs) without waiting for a request.
func (ws *WebServer) runPaygScheduler(ctx context.Context) {
	tick := func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[PAYG] scheduler panic recovered: %v", rec)
			}
		}()
		if ws.db != nil {
			ws.billAllResellerWallets(time.Now().Unix())
		}
	}
	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			tick()
			timer.Reset(time.Minute)
		}
	}
}

// --- admin PAYG settings route ------------------------------------------------

func (ws *WebServer) handlePaygSettings(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		_ = json.NewEncoder(w).Encode(ws.loadPaygSettings())
	case http.MethodPost, http.MethodPut:
		var in paygSettings
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, "Invalid request payload")
			return
		}
		for _, v := range []int64{in.DisplayDNSPrice, in.FixedHourly, in.UserHourly, in.MinCharge, in.PanelMinBalance} {
			if v < 0 || v > 1000000000000 {
				httpx.WriteJSONError(w, http.StatusBadRequest, "مبلغ نامعتبر است")
				return
			}
		}
		if in.PanelDefaultNodeMode != "" && in.PanelDefaultNodeMode != database.NodeModeMaster && in.PanelDefaultNodeMode != database.NodeModeOwn {
			httpx.WriteJSONError(w, http.StatusBadRequest, "حالت سرور نامعتبر است")
			return
		}
		if in.SellMode != "" && normalizeSellMode(in.SellMode) != strings.ToLower(strings.TrimSpace(in.SellMode)) {
			httpx.WriteJSONError(w, http.StatusBadRequest, "حالت فروش نامعتبر است")
			return
		}
		if err := ws.savePaygSettings(in); err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(ws.loadPaygSettings())
	default:
		httpx.WriteMethodNotAllowed(w, "GET, HEAD, POST, PUT")
	}
}
