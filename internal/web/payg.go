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
	"whiteprivatedns/internal/service"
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
	// The panel offer's two caps, shown to the buyer before
	// purchase and applied on purchase/renewal:
	// PanelDurationDays 0 = no fixed duration (balance-driven
	// PAYG only); >0 = each panel purchase grants that many days
	// (reseller.PanelOfferExpiresAt).
	// PanelMaxUsers 0 = unlimited users; >0 = hard user cap
	// (reseller.MaxUsers, enforced even for PAYG).
	PanelDurationDays int `json:"panel_duration_days"`
	PanelMaxUsers     int `json:"panel_max_users"`
	// PanelProducts is the panel-product catalogue the master
	// bot sells. Each product is explicitly one of the two
	// models — "payg" (Pay as you go, the wallet model above) or
	// "manual" («دستی»: fixed duration / user cap / traffic cap
	// for a fixed price) — chosen by the admin when the product
	// is added; there is no default type on the add form. Until
	// the admin saves a product list (PanelProductsSet), the
	// catalogue is the single legacy PAYG offer above, so panels
	// already on sale keep selling unchanged; that product
	// appears in the list (id "legacy-payg") and can be edited,
	// disabled or deleted like any other once the list is saved.
	PanelProducts    []panelProduct `json:"panel_products,omitempty"`
	PanelProductsSet bool           `json:"panel_products_set,omitempty"`
}

// panelProduct is one sellable panel product. PAYG products use
// the global hourly prices + PanelMinBalance (DurationDays 0 =
// no fixed duration, MaxUsers 0 = unlimited) exactly like the
// legacy offer; manual products carry their own fixed Price and
// a required DurationDays, with MaxUsers/TrafficCapGB 0 =
// unlimited.
type panelProduct struct {
	ID           string `json:"id"`
	Name         string `json:"name,omitempty"`
	BillingMode  string `json:"billing_mode"` // payg|manual (required, no default)
	Enabled      bool   `json:"enabled"`
	DurationDays int    `json:"duration_days"`
	// DurationMonths is whole CALENDAR months (round 84): the
	// term end is AddCalendarDuration(base, months, days), so
	// a 1-month product bought Jan 31 ends Feb 28/29, never a
	// flat 30 days. Months and days add (months first).
	DurationMonths int     `json:"duration_months,omitempty"`
	MaxUsers       int     `json:"max_users"`
	TrafficCapGB   float64 `json:"traffic_cap_gb,omitempty"`
	Price          int64   `json:"price,omitempty"`
	// PricePerUserMonth (round 84, manual only): monthly
	// pricing — the fixed price is derived as
	// rate * max_users * duration_months and stored in Price
	// on save, so every existing reader (order snapshot,
	// discount quote, delivery) charges the derived total.
	// Requires a positive user cap and duration_months > 0;
	// mutually exclusive with a hand-set differing Price.
	PricePerUserMonth int64 `json:"price_per_user_month,omitempty"`
}

// maxPanelDurationMonths bounds calendar-month panel terms.
const maxPanelDurationMonths = 120

// panelProductEffectivePrice is what a buyer pays for the
// product before discount: the derived monthly total when
// per-user-month pricing is set, else the fixed Price (0 for
// PAYG, whose amount is the minimum starting balance).
func panelProductEffectivePrice(p panelProduct) int64 {
	if p.PricePerUserMonth > 0 && p.MaxUsers > 0 && p.DurationMonths > 0 {
		return p.PricePerUserMonth * int64(p.MaxUsers) * int64(p.DurationMonths)
	}
	return p.Price
}

// panelTermEnd is the fixed-term end for a months+days panel
// duration from base (unix): calendar months (clamped,
// Asia/Tehran) first, then days. 0 months + 0 days = no fixed
// term (0).
func panelTermEnd(base int64, months, days int) int64 {
	if months <= 0 && days <= 0 {
		return 0
	}
	return service.AddCalendarDuration(time.Unix(base, 0), months, days).Unix()
}

const legacyPanelProductID = "legacy-payg"
const maxPanelProducts = 50

// Panel offer cap bounds, shared by every save surface (master
// panel route, bot web panel save_payg, in-bot admin).
const (
	maxPanelDurationDays = 36500 // service.MaxValidityDays
	maxPanelMaxUsers     = 1000000
)

// validatePanelOfferCaps is the strict numeric gate for the two
// offer caps: integers in range, nothing silently clamped on save.
func validatePanelOfferCaps(s paygSettings) error {
	if s.PanelDurationDays < 0 || s.PanelDurationDays > maxPanelDurationDays {
		return fmt.Errorf("مدت پنل باید بین ۰ تا %d روز باشد (۰ یعنی بدون محدودیت زمان)", maxPanelDurationDays)
	}
	if s.PanelMaxUsers < 0 || s.PanelMaxUsers > maxPanelMaxUsers {
		return fmt.Errorf("سقف کاربر پنل باید بین ۰ تا %d باشد (۰ یعنی نامحدود)", maxPanelMaxUsers)
	}
	if s.PanelSalesCap < 0 || s.PanelSalesCap > maxPanelMaxUsers {
		return fmt.Errorf("ظرفیت فروش پنل نامعتبر است")
	}
	return validatePanelProducts(s.PanelProducts)
}

// validatePanelProducts is the strict gate for the product
// catalogue: every product names its model explicitly (payg or
// manual — a missing type is an error, never a silent PAYG
// default), manual products carry a fixed duration and price,
// and caps are in range (0 = unlimited where the model allows).
func validatePanelProducts(products []panelProduct) error {
	if len(products) > maxPanelProducts {
		return fmt.Errorf("تعداد محصول پنل بیش از حد مجاز است (حداکثر %d)", maxPanelProducts)
	}
	seen := map[string]bool{}
	for i := range products {
		p := &products[i]
		if p.ID != "" {
			if seen[p.ID] {
				return fmt.Errorf("شناسهٔ محصول پنل تکراری است")
			}
			seen[p.ID] = true
		}
		if len([]rune(p.Name)) > 80 {
			return fmt.Errorf("نام محصول پنل بیش از حد طولانی است")
		}
		if p.DurationDays < 0 || p.DurationDays > maxPanelDurationDays {
			return fmt.Errorf("مدت محصول پنل باید بین ۰ تا %d روز باشد", maxPanelDurationDays)
		}
		if p.DurationMonths < 0 || p.DurationMonths > maxPanelDurationMonths {
			return fmt.Errorf("مدت ماهانهٔ محصول پنل باید بین ۰ تا %d ماه باشد", maxPanelDurationMonths)
		}
		if p.PricePerUserMonth < 0 || p.PricePerUserMonth > paygMaxAmountToman {
			return fmt.Errorf("قیمت ماهانهٔ هر کاربر نامعتبر است")
		}
		if p.MaxUsers < 0 || p.MaxUsers > maxPanelMaxUsers {
			return fmt.Errorf("سقف کاربر محصول پنل باید بین ۰ تا %d باشد (۰ یعنی نامحدود)", maxPanelMaxUsers)
		}
		if !validTrafficGB(p.TrafficCapGB) {
			return fmt.Errorf("سقف حجم محصول پنل نامعتبر است (۰ یعنی نامحدود)")
		}
		switch p.BillingMode {
		case database.BillingPayg:
			if p.Price != 0 || p.TrafficCapGB != 0 || p.PricePerUserMonth != 0 {
				return fmt.Errorf("محصول Pay as you go قیمت ثابت و سقف حجم ندارد؛ مبلغ آن حداقل موجودی شروع است")
			}
		case database.BillingManual:
			if p.DurationDays <= 0 && p.DurationMonths <= 0 {
				return fmt.Errorf("مدت محصول دستی باید بیشتر از صفر باشد (روز یا ماه)")
			}
			if p.PricePerUserMonth > 0 {
				if p.DurationMonths <= 0 || p.MaxUsers <= 0 {
					return fmt.Errorf("قیمت ماهانهٔ هر کاربر به مدت ماهانه و سقف کاربر مثبت نیاز دارد")
				}
				// Overflow-safe derived total, capped like a
				// fixed price.
				users := int64(p.MaxUsers)
				months := int64(p.DurationMonths)
				if p.PricePerUserMonth > paygMaxAmountToman/users/months {
					return fmt.Errorf("قیمت نهایی محصول ماهانه بیش از حد مجاز است")
				}
				derived := p.PricePerUserMonth * users * months
				if p.Price != 0 && p.Price != derived {
					return fmt.Errorf("قیمت ثابت با قیمت ماهانهٔ هر کاربر نمی‌خواند")
				}
				p.Price = derived
			} else if p.Price <= 0 || p.Price > paygMaxAmountToman {
				return fmt.Errorf("قیمت ثابت محصول دستی باید بیشتر از صفر باشد")
			}
		default:
			return fmt.Errorf("نوع محصول پنل را انتخاب کنید: Pay as you go یا دستی")
		}
	}
	return nil
}

// legacyPanelProduct is the pre-catalogue PAYG offer as a
// product, so existing sales keep working until the admin saves
// an explicit product list.
func legacyPanelProduct(s paygSettings) panelProduct {
	return panelProduct{
		ID: legacyPanelProductID, BillingMode: database.BillingPayg,
		Enabled: true, DurationDays: s.PanelDurationDays,
		MaxUsers: s.PanelMaxUsers,
	}
}

// panelProductsOf is the effective catalogue (all products,
// enabled or not) of a settings value: the saved list once the
// admin has saved one, otherwise the single legacy PAYG offer.
func panelProductsOf(s paygSettings) []panelProduct {
	if s.PanelProductsSet {
		return s.PanelProducts
	}
	if len(s.PanelProducts) > 0 {
		return s.PanelProducts
	}
	return []panelProduct{legacyPanelProduct(s)}
}

// enabledPanelProducts is what a buyer may buy right now.
func (ws *WebServer) enabledPanelProducts() []panelProduct {
	var out []panelProduct
	for _, p := range panelProductsOf(ws.loadPaygSettings()) {
		if p.Enabled {
			out = append(out, p)
		}
	}
	return out
}

// panelProductByID resolves a buyer's product choice. An empty
// id is accepted only when exactly one product is on sale (the
// pre-catalogue flow); with several products the buyer must
// choose, and an unknown/disabled id never falls back to
// another product.
func (ws *WebServer) panelProductByID(id string) (panelProduct, bool) {
	products := ws.enabledPanelProducts()
	if id == "" {
		if len(products) == 1 {
			return products[0], true
		}
		return panelProduct{}, false
	}
	for _, p := range products {
		if p.ID == id {
			return p, true
		}
	}
	return panelProduct{}, false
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

// loadPaygSettingsErr is loadPaygSettings with a corrupt stored
// record surfaced (round 19): the old load silently fell back to
// the factory defaults, so billing charged fabricated prices
// (70+70/hour) over whatever the operator had configured, with
// no error anywhere. Billing paths use this and refuse to move
// money; display paths keep the defaulting wrapper, which logs.
func (ws *WebServer) loadPaygSettingsErr() (paygSettings, error) {
	s := defaultPaygSettings()
	if ws.db != nil && ws.db.HasSetting(paygSettingsKey) {
		var stored paygSettings
		if err := ws.db.GetSetting(paygSettingsKey, &stored); err != nil {
			return s, fmt.Errorf("تنظیمات Pay as you go خراب است و خوانده نمی‌شود؛ صورتحساب متوقف شد تا تنظیمات اصلاح شود: %w", err)
		}
		s = stored
	}
	return normalizePaygSettings(s), nil
}

func (ws *WebServer) loadPaygSettings() paygSettings {
	s, err := ws.loadPaygSettingsErr()
	if err != nil {
		log.Printf("[PAYG] %v (showing defaults; billing refuses)", err)
	}
	return s
}

func normalizePaygSettings(s paygSettings) paygSettings {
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
	// Stored legacy/corrupt offer caps clamp to the safe side on
	// load (unlimited / no duration); saves validate strictly.
	if s.PanelDurationDays < 0 || s.PanelDurationDays > maxPanelDurationDays {
		s.PanelDurationDays = 0
	}
	if s.PanelMaxUsers < 0 || s.PanelMaxUsers > maxPanelMaxUsers {
		s.PanelMaxUsers = 0
	}
	// Stored products sanitize to the safe side on load: an
	// invalid/duplicate product is dropped (never sold), caps
	// clamp; saves validate strictly instead.
	if len(s.PanelProducts) > 0 {
		seen := map[string]bool{}
		kept := s.PanelProducts[:0]
		for _, p := range s.PanelProducts {
			one := []panelProduct{p}
			if p.ID == "" || seen[p.ID] ||
				validatePanelProducts(one) != nil {
				continue
			}
			p = one[0]
			seen[p.ID] = true
			kept = append(kept, p)
			if len(kept) >= maxPanelProducts {
				break
			}
		}
		s.PanelProducts = kept
	}
	if !s.PanelProductsSet && len(s.PanelProducts) == 0 {
		// No catalogue saved yet: the legacy PAYG offer is the
		// one product on sale, shown in the list so the admin
		// can edit/disable/delete it when saving a real list.
		s.PanelProducts = []panelProduct{legacyPanelProduct(s)}
	}
	if s.PanelProductsSet {
		// Legacy offer fields mirror the first PAYG product on
		// sale for older readers (wallet view, old forms).
		s.PanelDurationDays, s.PanelMaxUsers = 0, 0
		for _, p := range s.PanelProducts {
			if p.BillingMode == database.BillingPayg && p.Enabled {
				s.PanelDurationDays, s.PanelMaxUsers = p.DurationDays, p.MaxUsers
				break
			}
		}
	}
	return s
}

// paygSettingsMu serialises compare-settle-save so two price
// saves cannot interleave their settles (round 13). It is OUTER
// to paygMu (the settle takes paygMu); nothing takes it while
// holding paygMu.
var paygSettingsMu sync.Mutex

func (ws *WebServer) savePaygSettings(s paygSettings) error {
	// Round 17: the amount cap lives here, not only on the admin
	// route — the sales-panel save_payg surface saved unbounded
	// prices/minimums (a huge hourly price drains every panel, a
	// huge minimum blocks every charge).
	for _, v := range []int64{s.DisplayDNSPrice, s.FixedHourly,
		s.UserHourly, s.MinCharge, s.PanelMinBalance} {
		if v < 0 || v > paygMaxAmountToman {
			return fmt.Errorf("مبلغ نامعتبر است")
		}
	}
	if err := validatePanelOfferCaps(s); err != nil {
		return err
	}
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
	// Product catalogue resolution. A save that does not carry
	// panel_products at all preserves the stored catalogue; a
	// load-modify-save of the materialised legacy offer (single
	// legacy-payg product, list never saved) keeps the legacy
	// duration/cap fields authoritative for older forms; any
	// other list is an explicit catalogue save (the web panels
	// send panel_products_set:true with it) and the legacy
	// fields mirror its first PAYG product on sale.
	switch {
	case s.PanelProducts == nil:
		s.PanelProducts, s.PanelProductsSet = old.PanelProducts, old.PanelProductsSet
		if !s.PanelProductsSet {
			s.PanelProducts = []panelProduct{legacyPanelProduct(s)}
		}
	case !s.PanelProductsSet && len(s.PanelProducts) == 1 &&
		s.PanelProducts[0].ID == legacyPanelProductID:
		s.PanelProducts[0].DurationDays = s.PanelDurationDays
		s.PanelProducts[0].MaxUsers = s.PanelMaxUsers
	default:
		s.PanelProductsSet = true
		for i := range s.PanelProducts {
			if s.PanelProducts[i].ID == "" {
				s.PanelProducts[i].ID = "pp-" + sbRandomHex(6)
			}
			s.PanelProducts[i].Name = strings.TrimSpace(s.PanelProducts[i].Name)
		}
		if err := validatePanelProducts(s.PanelProducts); err != nil {
			return err
		}
		s.PanelDurationDays, s.PanelMaxUsers = 0, 0
		for _, p := range s.PanelProducts {
			if p.BillingMode == database.BillingPayg && p.Enabled {
				s.PanelDurationDays, s.PanelMaxUsers = p.DurationDays, p.MaxUsers
				break
			}
		}
	}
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
	return ws.setWalletBillingModeErr(resellerID, mode, now, trialEndsAt, func(w *database.ResellerWallet) error {
		if mutate != nil {
			mutate(w)
		}
		return nil
	})
}

// setWalletBillingModeErr is setWalletBillingMode with a mutate
// that can refuse (round 16): a manual-renewal baseline that
// cannot be read must abort the mode change, never save a wallet
// whose seen map was silently emptied (the next sync would then
// count every user's whole history against the new term, or the
// carry maths would read a fabricated accumulator).
func (ws *WebServer) setWalletBillingModeErr(resellerID, mode string, now, trialEndsAt int64, mutate func(*database.ResellerWallet) error) error {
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
		if err := mutate(w); err != nil {
			return err
		}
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

// manualPanelExpired reports whether a manual panel's fixed
// term has run out (purchased offer end, or an admin-set legacy
// expiry on a manual panel).
func manualPanelExpired(r *database.Reseller, now int64) bool {
	return (r.PanelOfferExpiresAt > 0 && r.PanelOfferExpiresAt <= now) ||
		(r.ExpiresAt > 0 && r.ExpiresAt <= now)
}

// syncManualWalletPre folds the manual panel's users' traffic
// into the wallet accumulator and flips Suspended when the
// term or the traffic cap runs out (and back on renewal, when
// the caps move). Caller holds paygMu (via billResellerWallet /
// the sweep). Usage is the sum over the panel's users of their
// consumed bytes: stored usage plus the local engine's pending
// bytes; per-client last-seen values make the total survive
// per-client resets (post-reset bytes count again) and
// deletions (already-counted bytes stay counted), so neither
// trick refunds volume. Data is never deleted on exhaustion —
// the panel and its users pause until renewed.
func (ws *WebServer) syncManualWalletPre(wallet *database.ResellerWallet, reseller *database.Reseller, now int64, pre *paygPreload) (*database.ResellerWallet, error) {
	var clients []*database.Client
	if pre != nil {
		clients = pre.clientsByReseller[reseller.ID]
	} else {
		heads, err := ws.db.ListClientBillingHeads()
		if err != nil {
			return nil, err
		}
		for i := range heads {
			if heads[i].OwnerResellerID == reseller.ID {
				clients = append(clients, &heads[i])
			}
		}
	}
	totals := make(map[string]int64, len(clients))
	for _, c := range clients {
		totals[c.ID] = ws.clientTrafficTotal(c)
	}
	dirty := foldManualTraffic(wallet, totals)
	used := wallet.ManualTrafficUsedBytes
	if now > wallet.LastBilledAt {
		wallet.LastBilledAt = now
		dirty = true
	}
	suspended := manualPanelExpired(reseller, now) ||
		(reseller.TrafficCapBytes > 0 && used >= reseller.TrafficCapBytes)
	if suspended != wallet.Suspended {
		wallet.UpdatedAt = now
		// The flip saves the whole wallet (accumulator included)
		// and bumps gateway configs so users drop/return at once.
		if err := ws.setWalletSuspendedPre(wallet, suspended, now, pre); err != nil {
			return nil, err
		}
		return ws.walletResultPre(wallet, pre)
	}
	if dirty {
		wallet.UpdatedAt = now
		if err := ws.saveWalletPre(wallet, pre); err != nil {
			return nil, err
		}
	}
	return ws.walletResultPre(wallet, pre)
}

// clientTrafficTotal is one user's consumed bytes: stored usage
// plus the local engine's not-yet-flushed pending bytes.
func (ws *WebServer) clientTrafficTotal(c *database.Client) int64 {
	total := int64(c.TrafficUsedBytes)
	if c.TrafficUsedBytes > math.MaxInt64 {
		total = math.MaxInt64
	}
	if ws.clients != nil {
		if pending := ws.clients.PendingTraffic(c.ID); pending > 0 {
			if int64(pending) > math.MaxInt64-total {
				total = math.MaxInt64
			} else {
				total += int64(pending)
			}
		}
	}
	return total
}

// foldManualTraffic folds current per-client totals into the
// wallet accumulator and re-baselines the seen map to those
// totals, in memory. It reports whether anything moved. A user
// first seen in this term counts everything they consumed
// (conversion/renewal baselines pre-existing users into the seen
// map); a per-client reset counts its post-reset bytes again
// while the pre-reset bytes stay counted; a deleted user's
// already-counted bytes stay counted and their seen entry drops.
// Round 16: this fold only sees totals that still exist — a
// reset or delete that lands BEFORE any fold erases the delta
// since the last fold, so every reset/delete path settles
// (billResellerWallet) before mutating the client.
func foldManualTraffic(wallet *database.ResellerWallet, totals map[string]int64) bool {
	seen := wallet.ManualTrafficSeen
	dirty := seen == nil
	if seen == nil {
		seen = map[string]int64{}
	}
	used := wallet.ManualTrafficUsedBytes
	for id, total := range totals {
		prev, known := seen[id]
		switch {
		case !known:
			used = saturatingAddInt64(used, total)
		case total >= prev:
			used = saturatingAddInt64(used, total-prev)
		default:
			used = saturatingAddInt64(used, total)
		}
		if !known || seen[id] != total {
			seen[id] = total
			dirty = true
		}
	}
	for id := range seen {
		if _, present := totals[id]; !present {
			delete(seen, id)
			dirty = true
		}
	}
	if used != wallet.ManualTrafficUsedBytes {
		dirty = true
	}
	wallet.ManualTrafficUsedBytes = used
	wallet.ManualTrafficSeen = seen
	return dirty
}

// manualTrafficTotals reads every current user's total for one
// panel. The error is surfaced (round 16): the old baseline
// helper swallowed a list failure into an empty map, so a
// renewal saved an empty seen map and the next sync counted
// every user's whole history against the fresh term.
func (ws *WebServer) manualTrafficTotals(resellerID string) (map[string]int64, error) {
	heads, err := ws.db.ListClientBillingHeads()
	if err != nil {
		return nil, err
	}
	totals := map[string]int64{}
	for i := range heads {
		c := &heads[i]
		if c.OwnerResellerID != resellerID {
			continue
		}
		totals[c.ID] = ws.clientTrafficTotal(c)
	}
	return totals, nil
}

// beginManualTerm starts a fresh manual volume for orderID (the
// panel order renewing/converting the panel; "" for an admin
// renewal, which is never idempotent-skipped): under paygMu it
// folds the current totals into the old term's accumulator,
// derives the unconsumed carry from oldCap, then resets the
// accumulator and baselines every user at the SAME totals — so
// consumption between an earlier sync and the baseline is
// neither free nor double-counted (round 16; the old flow
// synced, computed the carry, saved the cap, and only then
// baselined, gifting whatever was consumed in between). The
// carry persists on the wallet (ManualCarryBytes) beside
// ManualOrderID, so a retry that finds the reset already landed
// returns the exact carry for the cap save that follows.
// Caller holds the tenant's cap lock (lock order cap -> paygMu).
func (ws *WebServer) beginManualTerm(resellerID, orderID string, oldCap, now, termExpiresAt int64) (carry int64, err error) {
	paygMu.Lock()
	defer paygMu.Unlock()
	wallet, err := ws.ensureResellerWallet(resellerID, database.BillingManual, now, 0)
	if err != nil {
		return 0, err
	}
	if orderID != "" && wallet.BillingMode == database.BillingManual &&
		wallet.ManualOrderID == orderID {
		return wallet.ManualCarryBytes, nil // reset already landed
	}
	totals, err := ws.manualTrafficTotals(resellerID)
	if err != nil {
		return 0, err
	}
	carry = applyManualTermWallet(wallet, totals, oldCap, orderID, now, termExpiresAt)
	if err := ws.db.SaveResellerWalletIfResellerExists(*wallet); err != nil {
		return 0, err
	}
	return carry, nil
}

// applyManualTermWallet is the pure wallet half of a manual-term
// start (round 19 extraction): fold the old term, derive the
// carry, reset + baseline. The bot renewal path runs it inside
// MutateResellerAndWallet so the wallet reset and the reseller
// caps/expiry land in one transaction; beginManualTerm (admin
// path) saves the wallet on its own as before. Caller has
// already handled the idempotent already-applied order.
func applyManualTermWallet(wallet *database.ResellerWallet, totals map[string]int64, oldCap int64, orderID string, now, termExpiresAt int64) (carry int64) {
	if wallet.BillingMode == database.BillingManual {
		foldManualTraffic(wallet, totals)
		if oldCap > 0 {
			carry = oldCap - wallet.ManualTrafficUsedBytes
			if carry < 0 {
				carry = 0
			}
		}
	}
	wallet.BillingMode = database.BillingManual
	wallet.TrialEndsAt = 0
	wallet.ManualTrafficUsedBytes = 0
	wallet.ManualTrafficSeen = totals
	wallet.ManualOrderID = orderID
	wallet.ManualCarryBytes = carry
	wallet.ManualTermExpiresAt = termExpiresAt
	wallet.Suspended = false
	wallet.LastBilledAt = now
	wallet.UpdatedAt = now
	return carry
}

// baselineManualClient records a just-assigned user's current
// total in a manual panel's seen map (round 16), so usage from
// before the assignment is not counted against the manual cap
// at the next sync (a first-seen user otherwise counts their
// whole history). No-op for non-manual panels and for a user
// already baselined. Round 20: the total is read and the seen
// entry written under paygMu — the old flow captured the total
// outside the billing lock and only then queued for it, so a
// billing fold could land in between (counting the whole
// history) or the captured total could already be stale.
func (ws *WebServer) baselineManualClient(resellerID, clientID string, now int64) error {
	paygMu.Lock()
	defer paygMu.Unlock()
	return ws.baselineManualClientLocked(resellerID, clientID, now)
}

// baselineManualClientLocked is baselineManualClient for a caller
// already holding paygMu (the adoption path, where ownership and
// baseline must land atomically against billing).
func (ws *WebServer) baselineManualClientLocked(resellerID, clientID string, now int64) error {
	wallet, err := ws.db.GetResellerWallet(resellerID)
	if err != nil || wallet == nil || wallet.BillingMode != database.BillingManual {
		return nil
	}
	if _, known := wallet.ManualTrafficSeen[clientID]; known {
		return nil
	}
	client, err := ws.db.GetClientRaw(clientID)
	if err != nil || client == nil || client.OwnerResellerID != resellerID {
		return nil
	}
	if wallet.ManualTrafficSeen == nil {
		wallet.ManualTrafficSeen = map[string]int64{}
	}
	wallet.ManualTrafficSeen[clientID] = ws.clientTrafficTotal(client)
	wallet.UpdatedAt = now
	return ws.db.SaveResellerWalletIfResellerExists(*wallet)
}

var errAdoptSkip = errors.New("adoption skipped")

// adoptResellerBotClient assigns one scoped-bot client to its
// reseller (round 20). The whole sequence — fresh ownership
// check, the ownership mutation itself, the manual baseline and
// the billing segment — runs under paygMu, the same lock every
// billing fold takes:
//
//   - the mutation is MutateClient on the freshest record, not
//     the old GetClientRaw + whole-record SaveClient, whose
//     stale write undid any concurrent edit/registration/flush
//     that landed between the read and the save;
//   - the baseline lands before paygMu is released, so no
//     billing sweep can fold the client as first-seen (whole
//     pre-assignment history against the manual cap) in the
//     window between ownership becoming visible and the old
//     post-save baseline call.
//
// trial=true additionally requires THIS scope's trial marker on
// the fresh record. Returns true when the client is owned by
// the reseller afterwards (including the already-owned renewal
// case, where tracking/baseline are retried idempotently).
func (ws *WebServer) adoptResellerBotClient(r *database.Reseller, clientID string, trial bool, now int64) bool {
	paygMu.Lock()
	defer paygMu.Unlock()
	c, err := ws.db.GetClientRaw(clientID)
	if err != nil || c == nil {
		return false
	}
	if c.OwnerResellerID == r.ID {
		// Renewal of an already-owned client: retry the
		// tracking/baseline idempotently (a previous pass may
		// have failed either), still under the billing lock.
		_ = ws.trackResellerUserBillingErr(c.ID, r.ID, now)
		if err := ws.baselineManualClientLocked(r.ID, c.ID, now); err != nil {
			log.Printf("[PAYG] adoption baseline retry for client %s failed: %v", c.ID, err)
		}
		return true
	}
	if c.OwnerResellerID != "" {
		return false
	}
	scopedTrial := func(note string) bool {
		for _, field := range strings.Fields(note) {
			if strings.HasPrefix(field, "tg-trial:"+r.ID+":") {
				return true
			}
		}
		return false
	}
	if trial && !scopedTrial(c.Note) {
		return false // master/other-scope trial: not ours to take
	}
	nodeID := ""
	if c.NodeID == "" {
		if nodes := ws.allowedNodeIDsFor(r); len(nodes) > 0 {
			nodeID = nodes[0]
		}
	}
	mutated, err := ws.db.MutateClient(clientID, func(fresh *database.Client) error {
		// Re-decide on the freshest record inside the write
		// transaction: ownership or the trial marker may have
		// changed since the read above.
		if fresh.OwnerResellerID != "" {
			return errAdoptSkip
		}
		if trial && !scopedTrial(fresh.Note) {
			return errAdoptSkip
		}
		fresh.OwnerResellerID = r.ID
		if fresh.NodeID == "" {
			fresh.NodeID = nodeID
		}
		return nil
	})
	if err != nil || mutated == nil {
		return false
	}
	// Baseline + billing segment before releasing paygMu: no
	// fold can see the newly-owned client un-baselined.
	if err := ws.baselineManualClientLocked(r.ID, clientID, now); err != nil {
		log.Printf("[PAYG] adoption baseline for client %s failed: %v", clientID, err)
	}
	_ = ws.trackResellerUserBillingErr(clientID, r.ID, now)
	return true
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
	if wallet.BillingMode == database.BillingManual {
		if rerr != nil {
			return nil, rerr
		}
		return ws.syncManualWalletPre(wallet, reseller, now, pre)
	}
	// Round 19: corrupt PAYG settings stop billing loudly
	// before any clock/mode/balance mutation — never charge the
	// factory-default prices. LastBilledAt stays put, so the
	// period bills at the real price once settings are repaired.
	prices, err := ws.loadPaygSettingsErr()
	if err != nil {
		return nil, err
	}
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
	// Purchased offer duration: accrual stops at the offer end,
	// exactly like suspension — the expired gap is never
	// back-billed after a renewal (renewal extends from now).
	billUntil := now
	if rerr == nil && reseller.PanelOfferExpiresAt > 0 && reseller.PanelOfferExpiresAt < billUntil {
		billUntil = reseller.PanelOfferExpiresAt
	}
	if billUntil <= start {
		if now > wallet.LastBilledAt {
			wallet.LastBilledAt = now
			wallet.UpdatedAt = now
			if err := ws.saveWalletPre(wallet, pre); err != nil {
				return nil, err
			}
		}
		if wallet.BalanceMicro <= 0 {
			if err := ws.setWalletSuspendedPre(wallet, true, now, pre); err != nil {
				return nil, err
			}
		}
		return ws.walletResultPre(wallet, pre)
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
	segments, err := ws.activeUserSegmentsPre(resellerID, start, billUntil, pre)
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
	bounds = append(bounds, boundary{start, 0}, boundary{billUntil, 0})
	for _, seg := range segments {
		segStart, segEnd := seg[0], seg[1]
		if segStart < start {
			segStart = start
		}
		if segEnd == 0 || segEnd > billUntil {
			segEnd = billUntil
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
	// Exact integer arithmetic with a carried sub-micro
	// remainder (numerator over 3600), like the host panel:
	// rounding each short run half-up systematically
	// over-charged versus the exact hourly price.
	rem0 := wallet.BillingRemainder
	if rem0 < 0 || rem0 >= 3600 {
		rem0 = 0
	}
	numerator := big.NewInt(rem0)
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
		numerator.Add(numerator, seg)
	}
	totalMicro := new(big.Int)
	remainder := new(big.Int)
	totalMicro.QuoRem(numerator, big.NewInt(3600), remainder)
	wallet.BillingRemainder = remainder.Int64()
	charge := wallet.BalanceMicro
	if totalMicro.IsInt64() && totalMicro.Int64() < charge {
		charge = totalMicro.Int64()
	}
	if charge > wallet.BalanceMicro {
		charge = wallet.BalanceMicro
	}
	if !totalMicro.IsInt64() || charge < totalMicro.Int64() {
		// Suspended shortfall is not debt (host parity).
		wallet.BillingRemainder = 0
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
			row := walletLedgerRow(wallet.ResellerID, amount, wallet.BalanceMicro, "usage", orderID, periodStart, billUntil, now, detail)
			pre.queueWallet(wallet, &row)
		} else if err := ws.saveWalletWithTx(nil, wallet, amount, "usage", orderID, periodStart, billUntil, now, detail); err != nil {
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
	// Round 19: owner records for the node-eligibility billing
	// gate (a user on a node that cannot serve them accrues no
	// per-user fee).
	resellersByID map[string]*database.Reseller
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
	resellers, err := ws.db.ListResellers()
	if err != nil {
		return nil, err
	}
	pre := &paygPreload{
		clientsByID:       map[string]*database.Client{},
		clientsByReseller: map[string][]*database.Client{},
		billingByReseller: map[string][]database.ResellerUserBilling{},
		nodesByID:         map[string]*database.LogicalNode{},
		gatewaysByID:      map[string]*database.Gateway{},
		resellersByID:     map[string]*database.Reseller{},
	}
	for i := range resellers {
		pre.resellersByID[resellers[i].ID] = &resellers[i]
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

// resellerNodeBillable reports whether a reseller's user on
// nodeID can actually be served there: own-mode panels only on
// their own gateways, master-mode panels only on assigned
// master nodes (the built-in default node included — it is a
// master node like any other). A missing owner or, for a
// non-default node, a missing node/gateway record is not
// billable; the default node needs no record to judge (legacy
// panels predate it, and eligibility there is assignment-only).
func resellerNodeBillable(owner *database.Reseller, nodeID string, nodesByID map[string]*database.LogicalNode, gatewaysByID map[string]*database.Gateway) bool {
	if owner == nil {
		return false
	}
	if database.NormalizeNodeMode(owner.NodeMode) == database.NodeModeOwn {
		node := nodesByID[nodeID]
		if node == nil {
			return false
		}
		gw := gatewaysByID[node.GatewayID]
		return gw != nil && gw.OwnerResellerID == owner.ID
	}
	assigned := false
	for _, id := range owner.AllowedNodeIDs {
		if id == nodeID {
			assigned = true
		}
	}
	if !assigned {
		return false
	}
	if nodeID == database.DefaultInternalNodeID {
		return true
	}
	node := nodesByID[nodeID]
	if node == nil {
		return false
	}
	gw := gatewaysByID[node.GatewayID]
	return gw != nil && gw.OwnerResellerID == ""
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
	var owner *database.Reseller
	if pre != nil {
		billing = pre.billingByReseller[resellerID]
		clients = pre.clientsByReseller[resellerID]
		byID = pre.clientsByID
		nodesByID = pre.nodesByID
		gatewaysByID = pre.gatewaysByID
		owner = pre.resellersByID[resellerID]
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
		if r, err := ws.db.GetReseller(resellerID); err == nil {
			owner = r
		} else if !errors.Is(err, database.ErrResellerNotFound) {
			return nil, err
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
				// Round 24: the expiry sweep disables an expired
				// user before the next billing tick; dropping the
				// segment here lost the per-user fee up to expiry.
				// A disabled-but-expired user keeps the segment
				// capped at expiry; a disabled live user (toggle
				// settles first) still accrues nothing.
				if client.ExpiresAt.IsZero() ||
					client.ExpiresAt.Unix() > to {
					return
				}
				if segEnd == 0 || client.ExpiresAt.Unix() < segEnd {
					segEnd = client.ExpiresAt.Unix()
				}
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
			// Round 19: no per-user fee for a user no engine can
			// serve — on the built-in default node of an own-mode
			// or unassigned panel, on another tenant's gateway,
			// or on a master node never assigned to this panel.
			// This mirrors the gateway-config tenant filter and
			// the internal engine's eligibility exactly. (The
			// fixed panel fee still accrues; only the per-user
			// segment stops.)
			if !resellerNodeBillable(owner, nodeID, nodesByID, gatewaysByID) {
				return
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
	// Periodic sweep (round 20): one broken wallet must not
	// stop every healthy wallet from committing. Failures are
	// logged per wallet and their pending writes dropped; the
	// healthy batch still flushes.
	n, _ := ws.billAllResellerWalletsMode(now, false)
	return n
}

// billAllResellerWalletsErr is the price-change settle with its
// failure surfaced: the price-change path (round 13) must know
// the settle did not land before it saves a new price over the
// unbilled period, so this path stays all-or-nothing — a single
// failed wallet drops the whole deferred batch and the new
// price is not saved.
func (ws *WebServer) billAllResellerWalletsErr(now int64) (int, error) {
	return ws.billAllResellerWalletsMode(now, true)
}

func (ws *WebServer) billAllResellerWalletsMode(now int64, allOrNothing bool) (int, error) {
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
		} else {
			if firstErr == nil {
				firstErr = err
			}
			if !allOrNothing {
				// Round 20: report the broken wallet and drop
				// only ITS queued writes (a partial flip/clock
				// queued before the failure must not commit
				// without its charge); healthy wallets in the
				// same sweep still flush below.
				log.Printf("[PAYG] billing wallet %s failed (sweep continues): %v", w.ResellerID, err)
				if pre != nil {
					kept := pre.pending[:0]
					for _, pair := range pre.pending {
						if pair.Wallet.ResellerID != w.ResellerID {
							kept = append(kept, pair)
						}
					}
					pre.pending = kept
				}
			}
		}
	}
	if firstErr != nil && allOrNothing {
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
	// Partial mode: healthy wallets committed above; the first
	// failure is still reported to the caller.
	return n, firstErr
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

// reservedWalletKinds are ledger kinds only internal flows may
// stamp (round 17): panel_purchase/panel_wallet carry the panel
// order idempotency, usage is billing. A public/admin wallet
// charge accepting them let a caller pre-poison that idempotency
// (kind+order_id of a future panel order credited for a token
// amount, so the real settle then read "already credited").
var reservedWalletKinds = map[string]bool{
	"panel_purchase": true, "panel_wallet": true, "usage": true,
}

// validatePublicWalletKind gates a caller-supplied wallet kind/
// order id on the public and dashboard wallet endpoints.
func validatePublicWalletKind(kind, orderID string) error {
	k := strings.ToLower(strings.TrimSpace(kind))
	if reservedWalletKinds[k] {
		return fmt.Errorf("این نوع تراکنش داخلی است و از این مسیر قابل ثبت نیست")
	}
	if len(k) > 64 || len(strings.TrimSpace(orderID)) > 128 {
		return fmt.Errorf("نوع یا شناسه سفارش تراکنش بیش از حد طولانی است")
	}
	return nil
}

// creditResellerWallet credits a panel wallet; with an orderID the
// credit is idempotent. Returns (wallet, credited). The
// wallet.charged webhook is emitted AFTER paygMu is released and
// the credit has committed (round 15): emit rewrites the durable
// outbox record, and doing that O(queue) write under the money
// lock stalled every bill/credit/debit behind the webhook queue.
func (ws *WebServer) creditResellerWallet(resellerID string, amountToman int64, kind, orderID string, now int64, detail string) (*database.ResellerWallet, bool, error) {
	wallet, credited, event, err := ws.creditResellerWalletPending(resellerID, amountToman, kind, orderID, now, detail)
	if event != nil {
		ws.emitPublicEvent(event.event, event.data)
	}
	return wallet, credited, err
}

// creditResellerWalletPending is creditResellerWallet with the
// webhook event handed back instead of emitted, for callers that
// hold another lock (the reseller cap lock in panel settle, the
// bulk journal) and must emit only after releasing it / in one
// batched outbox write.
func (ws *WebServer) creditResellerWalletPending(resellerID string, amountToman int64, kind, orderID string, now int64, detail string) (*database.ResellerWallet, bool, *pendingPublicEvent, error) {
	paygMu.Lock()
	wallet, credited, event, err := ws.creditResellerWalletLocked(resellerID, amountToman, kind, orderID, now, detail)
	paygMu.Unlock()
	return wallet, credited, event, err
}

func (ws *WebServer) creditResellerWalletLocked(resellerID string, amountToman int64, kind, orderID string, now int64, detail string) (*database.ResellerWallet, bool, *pendingPublicEvent, error) {
	if kind == "" {
		kind = "charge"
	}
	amount, err := paygAmountMicro(amountToman)
	if err != nil {
		return nil, false, nil, err
	}
	if amount <= 0 {
		w, err := ws.ensureResellerWallet(resellerID, database.BillingLegacy, now, 0)
		return w, false, nil, err
	}
	if _, err := ws.ensureResellerWallet(resellerID, database.BillingLegacy, now, 0); err != nil {
		return nil, false, nil, err
	}
	// Settle usage first so a charge after suspension is not eaten
	// by the suspended period, then credit.
	wallet, err := ws.billResellerWalletLocked(resellerID, now)
	if err != nil {
		return nil, false, nil, err
	}
	if orderID != "" {
		if seen, err := ws.walletTxSeen(resellerID, orderID, kind); err != nil {
			return nil, false, nil, err
		} else if seen {
			// Already credited; still repair a suspension flip
			// that failed on the first attempt.
			if wallet.BalanceMicro > 0 && wallet.BillingMode != database.BillingManual &&
				!(wallet.BillingMode == database.BillingTrial && wallet.TrialEndsAt > now) {
				if err := ws.setWalletSuspended(wallet, false, now); err != nil {
					return nil, false, nil, err
				}
			}
			return wallet, false, nil, nil
		}
	}
	if wallet.BillingMode == database.BillingManual {
		// A manual («دستی») panel has no wallet to charge: it is
		// renewed with a manual product, never topped up.
		return wallet, false, nil, fmt.Errorf("پنل دستی کیف پول ندارد؛ برای ادامهٔ سرویس پنل را تمدید کنید")
	}
	if wallet.BalanceMicro > math.MaxInt64-amount {
		return nil, false, nil, fmt.Errorf("مبلغ نامعتبر است")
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
		return nil, false, nil, err
	}
	if !(mode == database.BillingTrial && wallet.TrialEndsAt > now) {
		if err := ws.setWalletSuspended(wallet, false, now); err != nil {
			return nil, false, nil, err
		}
	}
	w, err := ws.db.GetResellerWallet(resellerID)
	if err != nil {
		// The credit already committed; hand the event back with
		// the error so the caller still emits it (a retry would
		// find the order seen and emit nothing).
		return wallet, true, &pendingPublicEvent{event: "wallet.charged", data: map[string]any{
			"reseller_id": resellerID, "amount_toman": amountToman,
			"balance_micro": wallet.BalanceMicro, "kind": kind, "order_id": orderID,
		}}, err
	}
	// Wallet charge webhook for the main money movements, handed
	// back for emission after paygMu is released (round 15).
	return w, true, &pendingPublicEvent{event: "wallet.charged", data: map[string]any{
		"reseller_id": resellerID, "amount_toman": amountToman,
		"balance_micro": w.BalanceMicro, "kind": kind, "order_id": orderID,
	}}, nil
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
	if wallet.BillingMode == database.BillingManual {
		return wallet, false, fmt.Errorf("پنل دستی کیف پول ندارد؛ برای ادامهٔ سرویس پنل را تمدید کنید")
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
		settings, err := ws.loadPaygSettingsErr()
		if err != nil {
			httpx.WriteJSONErrorFor(w, http.StatusInternalServerError, err)
			return
		}
		_ = json.NewEncoder(w).Encode(settings)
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
		if err := validatePanelOfferCaps(in); err != nil {
			httpx.WriteJSONError(w, http.StatusBadRequest, err.Error())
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
