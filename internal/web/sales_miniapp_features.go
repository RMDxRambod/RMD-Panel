package web

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"strings"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Mini-app parity features (host reference): wallet transfer, free
// DNS trial, continue-payment, receipt resend, IP register
// and wallet auto-renew. All run under salesBotMu like every other
// mini-app action, so money moves stay atomic with one saveState.

// transferWalletBalance moves buyer wallet balance between two
// users of this bot scope. Recipient must already have started
// the bot. Returns a checkout error code, "" on success.
func (rt *salesBotRuntime) transferWalletBalance(from *salesBotUser, toID, amount int64) string {
	if !rt.walletEnabled() {
		return "plan_unavailable"
	}
	if amount <= 0 || amount > 10000000000 {
		return "amount_invalid"
	}
	if toID == from.ID || toID == 0 {
		return "amount_invalid"
	}
	to, ok := rt.state.Users[fmt.Sprintf("%d", toID)]
	if !ok || to == nil {
		return "recipient_not_found"
	}
	if rt.isBlocked(toID) {
		return "plan_unavailable"
	}
	transferID := "transfer:" + sbRandomHex(12)
	if _, ok := rt.walletMove(from.ID, -amount, "transfer_out", transferID); !ok {
		return "wallet_low"
	}
	if _, ok := rt.walletMove(toID, amount, "transfer_in", transferID); !ok {
		// Credit refused (overflow): roll the debit back whole.
		rt.walletMove(from.ID, amount, "transfer_out", transferID+":rollback")
		return "amount_invalid"
	}
	if err := rt.saveState(); err != nil {
		// Round 61: roll both legs back in memory. Leaving the
		// mutation behind let the idempotency defer persist it
		// on its own save while the buyer saw an error, and a
		// retry with the same key moved the money twice.
		rt.walletMove(toID, -amount, "transfer_in", transferID+":rollback")
		rt.walletMove(from.ID, amount, "transfer_out", transferID+":rollback")
		return "state_unavailable"
	}
	return ""
}

// continuePaymentOrder mints (or reuses, within 120s) the online
// payment link for the buyer's own pending/awaiting order, so
// repeated taps never create several live links.
func (rt *salesBotRuntime) continuePaymentOrder(u *salesBotUser, orderID, gatewayID string) (*salesBotOrder, string, string) {
	order, ok := rt.state.Orders[orderID]
	if !ok || order.TelegramUserID != u.ID {
		return nil, "", "plan_unavailable"
	}
	if order.Status != "pending" && order.Status != "awaiting_payment" {
		return nil, "", "plan_unavailable"
	}
	// Round 86: a pending order can already be Paid (verified
	// payment, provisioning failed / awaiting admin decision).
	// Minting a second payment link for it collects the money
	// twice, so refuse explicitly instead of reusing/minting.
	if order.Paid {
		return nil, "", "already_paid"
	}
	if order.PayMethod != "online" && order.PayMethod != "wallet_online" {
		return nil, "", "online_unavailable"
	}
	// Round 84: the overall order lifetime cap. Past it the
	// order expires (holds released) instead of minting
	// another link that extends it forever.
	if order.CreatedAt > 0 &&
		rt.now >= order.CreatedAt+maxOrderPaymentLifetimeSeconds {
		if order.Status == "awaiting_payment" {
			order.PaymentExpiresAt = rt.now
			rt.expireAwaitingOrder(order)
			rt.saveState()
		}
		return nil, "", "plan_unavailable"
	}
	if gatewayID == "" {
		gatewayID = order.GatewayID
	}
	if order.PayLinkURL != "" && order.PayLinkGateway == gatewayID &&
		rt.now-order.PayLinkClaimAt < 120 && order.Status == "awaiting_payment" {
		return order, order.PayLinkURL, ""
	}
	// Round 67: snapshot before startOnlinePayment mutates
	// the EXISTING order. On save failure the mutation used
	// to stay in memory and the idempotency defer persisted
	// a GatewayRef whose link the buyer never saw, silently
	// invalidating the link in their hand.
	snapshot := *order
	payURL, _, err := rt.startOnlinePayment(order, gatewayID)
	if err != nil {
		*order = snapshot
		if ce, ok := err.(*checkoutError); ok {
			return nil, "", ce.code
		}
		return nil, "", "online_unavailable"
	}
	order.PayLinkURL = payURL
	order.PayLinkGateway = gatewayID
	order.PayLinkClaimAt = rt.now
	if err := rt.saveState(); err != nil {
		*order = snapshot
		return nil, "", "state_unavailable"
	}
	return order, payURL, ""
}

// resendReceiptMini re-registers a rejected card order's receipt
// from the mini app (text receipt; photo receipts stay in the bot).
func (rt *salesBotRuntime) resendReceiptMini(u *salesBotUser, orderID, receipt string) string {
	order, ok := rt.state.Orders[orderID]
	if !ok || order.TelegramUserID != u.ID || order.Status != "rejected" {
		return "resend_unavailable"
	}
	if order.Kind == "topup" || order.Kind == "panel_wallet" {
		// Host parity: wallet charges need a receipt photo in the bot.
		return "resend_unavailable"
	}
	if order.PayMethod != "card" && order.PayMethod != "wallet_card" {
		return "resend_unavailable"
	}
	// Round 86: resubmitting re-enters pending like a fresh
	// checkout, so the sales pause for this order kind applies
	// (admin / existing-panel-owner renewal / wallet-charge
	// exemptions live in resendReceiptPaused). The order stays
	// rejected and resendable once sales resume.
	if rt.resendReceiptPaused(order) {
		return "paused"
	}
	receipt = strings.TrimSpace(receipt)
	if len([]rune(receipt)) < 4 {
		return "receipt_required"
	}
	if order.ReceiptResubmits >= sbMaxReceiptResubmits || order.ExternalRefunded {
		return "resend_unavailable"
	}
	rt.expireAwaitingPayments()
	if limit := rt.pendingLimit(); limit > 0 && rt.pendingOrderCount(u.ID) >= limit {
		return "duplicate_order"
	}
	if order.FirstBuyReserved && rt.firstBuyPercentFor(u.ID, order.ID) == 0 &&
		rt.shop().FirstBuyPercent > 0 {
		return "plan_unavailable"
	}
	if order.DiscountCode != "" && !order.CouponCounted {
		if _, reason := rt.couponDiscountFor(order.DiscountCode, order.ListPrice, u.ID); reason != "" {
			return "coupon:" + reason
		}
	}
	// Round 82: re-entering pending re-acquires the plan's stock
	// slot (rejection freed it; another order may hold the last
	// one now). Renewals exempt, the order itself not counted,
	// refused before any money/coupon moves.
	if rt.orderStockExhausted(order) {
		return "plan_unavailable"
	}
	// Round 66: snapshot for save-failure rollback below.
	snapshot := *order
	couponWasCounted := order.CouponCounted
	walletWasRefunded := order.WalletRefunded
	sum := sha256.Sum256([]byte("||" + receipt))
	hash := hex.EncodeToString(sum[:])
	for _, o := range rt.state.Orders {
		if o.ID != order.ID && o.ReceiptHash == hash && o.Status != "rejected" {
			return "receipt_reused"
		}
	}
	if order.WalletUsed > 0 && order.WalletRefunded {
		if _, ok := rt.walletMove(u.ID, -order.WalletUsed, "purchase", order.ID); !ok {
			return "wallet_low"
		}
		order.WalletRefunded = false
	}
	order.ReceiptText, order.ReceiptFileID, order.ReceiptKind = receipt, "", ""
	order.ReceiptHash = hash
	rt.countCouponUse(order)
	order.Status = "pending"
	order.RejectReason = ""
	order.DecidedBy, order.DecidedAt = "", 0
	order.ReceiptResubmits++
	order.UpdatedAt = rt.now
	if err := rt.saveState(); err != nil {
		// Round 66: roll back in memory; leaving the
		// mutation let the idempotency defer persist a
		// pending order the admin was never notified of.
		if order.CouponCounted && !couponWasCounted {
			rt.releaseCouponUse(order)
		}
		walletMoved := order.WalletUsed > 0 &&
			walletWasRefunded && !order.WalletRefunded
		*order = snapshot
		if walletMoved {
			rt.walletMove(u.ID, order.WalletUsed,
				"refund", order.ID+":resend-rollback")
		}
		return "receipt_save_failed"
	}
	// notifyAdminOrder also runs card-review "none" auto-approve.
	rt.notifyAdminOrder(order)
	return ""
}

// ownSubClient resolves a subscription owned by this buyer in scope.
func (rt *salesBotRuntime) ownSubClient(u *salesBotUser, clientID string) (*salesBotSubscription, *database.Client) {
	sub, ok := rt.state.Subscriptions[clientID]
	if !ok || sub.TelegramUserID != u.ID {
		return nil, nil
	}
	client := rt.clientFor(sub)
	if client == nil {
		return nil, nil
	}
	return sub, client
}

// registerSubIP registers the request IP (never a buyer-typed one)
// after checking the registration secret, like the portal. In
// no-password mode the authenticated mini-app session alone
// authorizes it and any secret field is ignored.
//
// There is deliberately no buyer-side delete/reset-IP path: a new
// address simply registers, and when the device cap is full the
// database layer replaces the oldest entry, so the buyer is never
// stuck needing to delete first. replaced names the displaced
// addresses (empty when the address was added under the cap) and
// already reports a repeat registration of the same address, so the
// caller can answer with a clear registered/replaced notice.
// Operator/reseller IP removal stays in the panel (remove_ip).
func (rt *salesBotRuntime) registerSubIP(u *salesBotUser, clientID, secret, ip string) (string, []string, bool) {
	_, client := rt.ownSubClient(u, clientID)
	if client == nil {
		return "no_sub", nil, false
	}
	noPassword := rt.ws.ipRegisterNoPassword()
	if !noPassword && strings.TrimSpace(secret) == "" {
		return "secret_required", nil, false
	}
	if net.ParseIP(ip) == nil {
		return "ip_invalid", nil, false
	}
	var already bool
	var replaced []string
	var regErr error
	if noPassword {
		_, already, replaced, regErr = rt.ws.db.RegisterIPForClientResult(client.ID, ip)
	} else {
		_, already, replaced, regErr = rt.ws.db.RegisterIPForClientSecretResult(client.ID, secret, ip)
	}
	if regErr != nil {
		err := regErr
		switch {
		case strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "already bound"):
			return "ip_conflict", nil, false
		case strings.Contains(err.Error(), "expired"):
			return "sub_expired", nil, false
		case strings.Contains(err.Error(), "suspended") || strings.Contains(err.Error(), "quota"):
			return "sub_inactive", nil, false
		default:
			return "secret_invalid", nil, false
		}
	}
	if rt.ws.clients != nil {
		rt.ws.clients.Reload()
	}
	rt.ws.bumpAllGatewayConfigs(rt.now)
	return "", replaced, already
}

// ipRegisterNotice is the clear success line for a mini-app IP
// registration: plain registered, already registered, or replaced
// the oldest address when the device cap was full.
func ipRegisterNotice(lang string, replaced []string, already bool) string {
	switch {
	case len(replaced) > 0:
		return shopText(lang,
			"✅ آی‌پی جدید ثبت شد و جای آی‌پی قدیمی نشست؛ نیازی به حذف دستی نیست.",
			"✅ Your new IP is registered and replaced the old one; no manual delete is needed.")
	case already:
		return shopText(lang,
			"✅ این آی‌پی از قبل روی اشتراک شما ثبت بود.",
			"✅ This IP was already registered on your subscription.")
	default:
		return shopText(lang,
			"✅ آی‌پی فعلی با موفقیت روی اشتراک شما ثبت شد.",
			"✅ Your current IP was registered on your subscription.")
	}
}

// ipRegisterErrText is the clear failure line for the IP codes
// registerSubIP and the legacy delete/reset actions can return;
// "" means the code is not an IP code and the caller falls back to
// the generic checkout texts.
func ipRegisterErrText(lang, code string) string {
	switch code {
	case "secret_required":
		return shopText(lang,
			"❌ ثبت آی‌پی انجام نشد: رمز ثبت را وارد کنید؛ رمز روی کارت تحویل اشتراک کنار لینک است.",
			"❌ IP registration failed: enter your registration secret; it is on the delivery card next to the link.")
	case "secret_invalid":
		return shopText(lang,
			"❌ ثبت آی‌پی انجام نشد: رمز ثبت اشتباه است. آی‌پی قبلی شما سر جایش ماند.",
			"❌ IP registration failed: the registration secret is wrong. Your previous IP is unchanged.")
	case "ip_invalid":
		return shopText(lang,
			"❌ ثبت آی‌پی انجام نشد: آی‌پی فعلی شما خوانا نبود؛ اینترنت را بررسی و دوباره تلاش کنید.",
			"❌ IP registration failed: your current IP could not be read; check your connection and try again.")
	case "ip_conflict":
		return shopText(lang,
			"❌ ثبت آی‌پی انجام نشد: این آی‌پی روی اشتراک دیگری ثبت است؛ به پشتیبانی پیام بدهید.",
			"❌ IP registration failed: this IP is registered on another subscription; message support.")
	case "sub_expired":
		return shopText(lang,
			"❌ ثبت آی‌پی انجام نشد: اشتراک شما منقضی شده است؛ اول تمدید کنید.",
			"❌ IP registration failed: your subscription has expired; renew it first.")
	case "sub_inactive":
		return shopText(lang,
			"❌ ثبت آی‌پی انجام نشد: اشتراک شما غیرفعال است یا حجمش تمام شده؛ به پشتیبانی پیام بدهید.",
			"❌ IP registration failed: your subscription is suspended or out of traffic; message support.")
	case "ip_action_unsupported":
		return shopText(lang,
			"❌ حذف آی‌پی برای خریدار وجود ندارد؛ برای عوض‌کردن آی‌پی فقط آی‌پی جدید را ثبت کنید تا خودکار جای قدیمی بنشیند.",
			"❌ There is no buyer delete-IP option; to change your IP just register the new one and it replaces the old automatically.")
	}
	return ""
}

// autoRenewPrice is the current renewal due for a sub's plan.
func (rt *salesBotRuntime) autoRenewPrice(u *salesBotUser, sub *salesBotSubscription) (service.SalesPlan, int64, bool) {
	plan, ok := rt.planByID(sub.PlanID)
	if !ok || !sbValidPlan(plan) {
		return plan, 0, false
	}
	quote, _ := rt.quotePlan(u.ID, plan.Price, "")
	return plan, quote.Due, true
}

// setAutoRenew enables (with buyer-confirmed amount cap) or
// disables wallet auto-renew for the buyer's own sub.
func (rt *salesBotRuntime) setAutoRenew(u *salesBotUser, clientID string, enable bool, confirmAmount int64) string {
	sub, client := rt.ownSubClient(u, clientID)
	if sub == nil {
		return "no_sub"
	}
	if !enable {
		prevOn, prevCap, prevAt := sub.AutoRenew, sub.AutoRenewMaxAmount, sub.UpdatedAt
		sub.AutoRenew = false
		sub.AutoRenewMaxAmount = 0
		sub.UpdatedAt = rt.now
		if err := rt.saveState(); err != nil {
			// Round 84: never report success on a failed
			// save; roll back so the idempotency defer
			// cannot persist it behind the error.
			sub.AutoRenew, sub.AutoRenewMaxAmount, sub.UpdatedAt = prevOn, prevCap, prevAt
			return "state_unavailable"
		}
		return ""
	}
	if client.ExpiresAt.IsZero() {
		return "lifetime_no_auto_renew"
	}
	if !rt.walletEnabled() || !rt.ws.dnsSellEnabled() {
		return "plan_unavailable"
	}
	_, price, ok := rt.autoRenewPrice(u, sub)
	if !ok || price <= 0 {
		return "plan_unavailable"
	}
	if confirmAmount != price {
		return "price_changed"
	}
	prevOn, prevCap, prevAt := sub.AutoRenew, sub.AutoRenewMaxAmount, sub.UpdatedAt
	sub.AutoRenew = true
	sub.AutoRenewMaxAmount = price
	sub.UpdatedAt = rt.now
	if err := rt.saveState(); err != nil {
		sub.AutoRenew, sub.AutoRenewMaxAmount, sub.UpdatedAt = prevOn, prevCap, prevAt
		return "state_unavailable"
	}
	return ""
}

// autoRenewClaimStaleSeconds bounds how long an auto-renew claim
// may sit without a corresponding order before it is treated as
// orphaned by a crash (round 86). Creating the order is
// synchronous and takes seconds; five minutes is generous.
const autoRenewClaimStaleSeconds = 5 * 60

// releaseStaleAutoRenewClaim frees a claim on expiry that no
// renewal order ever landed for, so the cycle can still charge
// instead of being burned by a crash between saving the claim
// and creating the order (round 86). A fresh claim, or one with a
// corresponding renewal order (same client, not rejected, and
// either stamped with this pre-expiry or created at/after the
// claim), is kept. A legacy claim without a timestamp is treated
// as stale when no order matches: a landed renewal would have
// moved the client expiry past the claim, so claim == current
// expiry with no order means it never charged. Returns true when
// the claim was freed (and persisted) and processing may proceed.
func (rt *salesBotRuntime) releaseStaleAutoRenewClaim(sub *salesBotSubscription, expiry int64) bool {
	if sub.AutoRenewClaimAt > 0 &&
		rt.now-sub.AutoRenewClaimAt < autoRenewClaimStaleSeconds {
		return false
	}
	for _, o := range rt.state.Orders {
		if o == nil || o.Kind != "renewal" ||
			o.PanelClientID != sub.PanelClientID || o.Status == "rejected" {
			continue
		}
		if o.PreExpiry == expiry ||
			(sub.AutoRenewClaimAt > 0 && o.CreatedAt >= sub.AutoRenewClaimAt) {
			return false
		}
	}
	prevExpiry, prevAt, prevUpdated := sub.AutoRenewClaimExpiry, sub.AutoRenewClaimAt, sub.UpdatedAt
	sub.AutoRenewClaimExpiry, sub.AutoRenewClaimAt = 0, 0
	sub.UpdatedAt = rt.now
	if err := rt.saveState(); err != nil {
		sub.AutoRenewClaimExpiry, sub.AutoRenewClaimAt, sub.UpdatedAt = prevExpiry, prevAt, prevUpdated
		return false
	}
	return true
}

// processAutoRenewals charges due auto-renew subs from the wallet.
// Window: expiry within a day ahead to a week past. A price above
// the buyer-confirmed cap disables auto-renew and notifies instead
// of charging. The (sub, expiry) claim makes retries idempotent.
func (rt *salesBotRuntime) processAutoRenewals() {
	if !rt.walletEnabled() || !rt.ws.dnsSellEnabled() {
		return
	}
	for _, sub := range rt.state.Subscriptions {
		if sub == nil || !sub.AutoRenew {
			continue
		}
		client := rt.clientFor(sub)
		// Round 80: only an enabled subscription auto-renews —
		// a suspended/disabled client is never charged back to
		// life (the buyer-blocked check below is the other half).
		if client == nil || !client.Enabled || client.ExpiresAt.IsZero() {
			continue
		}
		expiry := client.ExpiresAt.Unix()
		if expiry > rt.now+86400 || expiry < rt.now-7*86400 {
			continue
		}
		if sub.AutoRenewClaimExpiry == expiry &&
			!rt.releaseStaleAutoRenewClaim(sub, expiry) {
			continue
		}
		u := rt.state.Users[fmt.Sprintf("%d", sub.TelegramUserID)]
		if u == nil || rt.isBlocked(u.ID) {
			continue
		}
		plan, price, ok := rt.autoRenewPrice(u, sub)
		if !ok {
			continue
		}
		lang := u.Lang
		if sub.AutoRenewMaxAmount <= 0 || price > sub.AutoRenewMaxAmount {
			sub.AutoRenew = false
			sub.AutoRenewMaxAmount = 0
			sub.UpdatedAt = rt.now
			rt.saveState()
			_ = rt.sendHTML(u.ID, shopText(lang,
				"تمدید خودکار اشتراک شما به‌خاطر تغییر قیمت متوقف شد و مبلغی کم نشد؛ برای ادامه از ربات تمدید کنید.",
				"Auto-renew was stopped because the price changed; nothing was charged. Renew from the bot to continue."),
				inlineKeyboard(sbMainRow(lang)))
			continue
		}
		if u.WalletBalance < price {
			continue // retry while inside the window
		}
		// Claim this expiry before charging, stamped (round 86)
		// so a crash before the order exists ages out instead
		// of burning the cycle.
		sub.AutoRenewClaimExpiry = expiry
		sub.AutoRenewClaimAt = rt.now
		sub.UpdatedAt = rt.now
		if err := rt.saveState(); err != nil {
			sub.AutoRenewClaimExpiry, sub.AutoRenewClaimAt = 0, 0
			continue
		}
		order, _, _, err := rt.createPlanOrder(u, "renewal", plan, sub.PanelClientID, "", "wallet", "", "")
		if err != nil || order == nil || order.Status != "approved" {
			// Release the claim so a later run can retry inside
			// the window; createPlanOrder itself is atomic.
			sub.AutoRenewClaimExpiry, sub.AutoRenewClaimAt = 0, 0
			rt.saveState()
			continue
		}
		// Tag the ledger kind as auto_renew for reporting.
		for i := range rt.state.WalletTxns {
			txn := &rt.state.WalletTxns[i]
			if txn.OrderID == order.ID && txn.TelegramUser == u.ID && txn.Delta < 0 {
				txn.Kind = "auto_renew"
			}
		}
		rt.saveState()
		_ = rt.sendHTML(u.ID, shopText(lang,
			fmt.Sprintf("✅ اشتراک شما خودکار از کیف پول تمدید شد. مبلغ: <b>%s</b>", sbFormatPrice(price, lang)),
			fmt.Sprintf("✅ Your subscription was auto-renewed from your wallet. Amount: <b>%s</b>", sbFormatPrice(price, lang))),
			inlineKeyboard(sbMainRow(lang)))
	}
}
