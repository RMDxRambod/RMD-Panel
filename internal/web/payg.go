package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
// LOCK ORDER (round 4): paygMu is OUTER, gatewayMu is INNER.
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

func (ws *WebServer) savePaygSettings(s paygSettings) error {
	s.PanelDefaultNodeMode = database.NormalizeNodeMode(s.PanelDefaultNodeMode)
	s.SellMode = normalizeSellMode(s.SellMode)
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
	w, err := ws.db.GetResellerWallet(resellerID)
	if err == nil {
		return w, nil
	}
	if mode == "" {
		mode = database.BillingLegacy
	}
	w = &database.ResellerWallet{
		ResellerID: resellerID, BillingMode: mode, TrialEndsAt: trialEndsAt,
		LastBilledAt: now, CreatedAt: now, UpdatedAt: now,
	}
	if err := ws.db.SaveResellerWallet(*w); err != nil {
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
	return ws.db.SaveWalletWithTx(*next, &row)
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
	return ws.db.SaveResellerWallet(*w)
}

// setWalletSuspended flips the flag and, on a real change, bumps
// every gateway config and rebuilds the local DNS index so suspended
// users drop out of service (and return on charge) at once.
func (ws *WebServer) setWalletSuspended(w *database.ResellerWallet, suspended bool, now int64) error {
	if w.Suspended == suspended {
		return nil
	}
	prev := w.Suspended
	w.Suspended = suspended
	w.UpdatedAt = now
	if err := ws.db.SaveResellerWallet(*w); err != nil {
		w.Suspended = prev
		return err
	}
	ws.bumpAllGatewayConfigs(now)
	if ws.clients != nil {
		ws.clients.Reload()
	}
	return nil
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
			if err := ws.db.SaveResellerWallet(*wallet); err != nil {
				return nil, err
			}
		}
		if wallet.BillingMode == database.BillingPayg && wallet.BalanceMicro <= 0 {
			if err := ws.setWalletSuspended(wallet, true, now); err != nil {
				return nil, err
			}
		}
		return ws.db.GetResellerWallet(resellerID)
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
		if err := ws.db.SaveResellerWallet(*wallet); err != nil {
			return nil, err
		}
	}
	if now <= start {
		if wallet.BalanceMicro <= 0 {
			if err := ws.setWalletSuspended(wallet, true, now); err != nil {
				return nil, err
			}
		}
		return ws.db.GetResellerWallet(resellerID)
	}
	if wallet.BalanceMicro <= 0 {
		// Suspended: accrual pauses, no debt piles up.
		wallet.LastBilledAt = now
		wallet.UpdatedAt = now
		if err := ws.db.SaveResellerWallet(*wallet); err != nil {
			return nil, err
		}
		if err := ws.setWalletSuspended(wallet, true, now); err != nil {
			return nil, err
		}
		return ws.db.GetResellerWallet(resellerID)
	}
	prices := ws.loadPaygSettings()
	segments, err := ws.activeUserSegments(resellerID, start, now)
	if err != nil {
		return nil, err
	}
	points := map[int64]bool{start: true, now: true}
	for _, seg := range segments {
		for _, p := range []int64{seg[0], seg[1]} {
			if p > start && p < now {
				points[p] = true
			}
		}
	}
	sorted := make([]int64, 0, len(points))
	for p := range points {
		sorted = append(sorted, p)
	}
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	totalMicro := new(big.Int)
	var userSeconds int64
	for i := 0; i+1 < len(sorted); i++ {
		a, b := sorted[i], sorted[i+1]
		if b <= a {
			continue
		}
		users := int64(0)
		for _, seg := range segments {
			if seg[0] <= a && (seg[1] == 0 || seg[1] > a) {
				users++
			}
		}
		userSeconds += users * (b - a)
		// Exact integer micro-Toman, rounded half-up per segment,
		// computed in big.Int so price*users*seconds cannot wrap.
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
		// Balance + usage ledger in one transaction, with a
		// deterministic per-period order id: a crash/retry of the
		// same period can neither double-charge nor lose the row.
		orderID := fmt.Sprintf("usage:%s:%d:%d", resellerID, start, now)
		if err := ws.saveWalletWithTx(nil, wallet, -charge, "usage", orderID, start, now, now,
			fmt.Sprintf("fixed+users user_seconds=%d", userSeconds)); err != nil {
			return nil, err
		}
	} else if err := ws.db.SaveResellerWallet(*wallet); err != nil {
		return nil, err
	}
	if err := ws.setWalletSuspended(wallet, newBalance <= 0, now); err != nil {
		return nil, err
	}
	return ws.db.GetResellerWallet(resellerID)
}

// activeUserSegments returns [start,end) accrual segments (end 0 =
// open) for the reseller's users overlapping [from,to): a disabled
// user accrues nothing, an expired user stops at expiry, a deleted
// user stops at segment end, an orphaned open segment accrues
// nothing instead of forever.
func (ws *WebServer) activeUserSegments(resellerID string, from, to int64) ([][2]int64, error) {
	billing, err := ws.db.ListResellerUserBilling(resellerID)
	if err != nil {
		return nil, err
	}
	clients, err := ws.db.ListClientsRaw()
	if err != nil {
		return nil, err
	}
	byID := map[string]*database.Client{}
	for i := range clients {
		byID[clients[i].ID] = &clients[i]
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
	for i := range clients {
		c := &clients[i]
		if c.OwnerResellerID != resellerID || seen[c.ID] {
			continue
		}
		add(c.CreatedAt.Unix(), 0, c)
	}
	return segments, nil
}

func (ws *WebServer) billAllResellerWallets(now int64) int {
	wallets, err := ws.db.ListResellerWallets()
	if err != nil {
		return 0
	}
	n := 0
	for _, w := range wallets {
		if w.BillingMode == database.BillingLegacy || w.BillingMode == "" {
			continue
		}
		if _, err := ws.billResellerWallet(w.ResellerID, now); err == nil {
			n++
		}
	}
	return n
}

// settleResellerBilling bills up to now before a state change so the
// inactive period after it is never back-billed.
func (ws *WebServer) settleResellerBilling(resellerID string, now int64) {
	if resellerID != "" {
		_, _ = ws.billResellerWallet(resellerID, now)
	}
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
		if _, seen, err := ws.db.WalletTxByOrder(orderID, kind); err != nil {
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
		if _, seen, err := ws.db.WalletTxByOrder(orderID, kind); err != nil {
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
	b, err := ws.db.GetResellerUserBilling(userID)
	if err != nil {
		// Distinguish "no record" from a broken store: only the
		// former is a clean no-op. GetResellerUserBilling returns
		// ErrResellerNotFound for a missing row.
		if errors.Is(err, database.ErrResellerNotFound) {
			return nil
		}
		return err
	}
	if b == nil || b.EndedAt != 0 {
		return nil
	}
	b.EndedAt = now
	// No inline bill: this runs inside gatewayMu-held cascades and
	// billing takes paygMu (lock order paygMu -> gatewayMu). The
	// segment end caps accrual at now; the minute scheduler (and
	// the next heartbeat/join settlement) bills the final period.
	return ws.db.SaveResellerUserBilling(*b)
}

// runPaygScheduler bills every non-legacy wallet each minute beside
// the sales-bot scheduler, so an exhausted panel suspends (and its
// users drop from DNS/node configs) without waiting for a request.
func (ws *WebServer) runPaygScheduler(ctx context.Context) {
	tick := func() {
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
