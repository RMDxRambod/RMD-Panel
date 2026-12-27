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
// DNS trial, continue-payment, receipt resend, IP reset/register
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
	if order.PayMethod != "online" && order.PayMethod != "wallet_online" {
		return nil, "", "online_unavailable"
	}
	if gatewayID == "" {
		gatewayID = order.GatewayID
	}
	if order.PayLinkURL != "" && order.PayLinkGateway == gatewayID &&
		rt.now-order.PayLinkClaimAt < 120 && order.Status == "awaiting_payment" {
		return order, order.PayLinkURL, ""
	}
	payURL, _, err := rt.startOnlinePayment(order, gatewayID)
	if err != nil {
		if ce, ok := err.(*checkoutError); ok {
			return nil, "", ce.code
		}
		return nil, "", "online_unavailable"
	}
	order.PayLinkURL = payURL
	order.PayLinkGateway = gatewayID
	order.PayLinkClaimAt = rt.now
	rt.saveState()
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

// resetSubIP clears the registered IPs of the buyer's own sub.
func (rt *salesBotRuntime) resetSubIP(u *salesBotUser, clientID string) string {
	_, client := rt.ownSubClient(u, clientID)
	if client == nil {
		return "no_sub"
	}
	if len(client.AllowedIPs) == 0 {
		return "ip_not_registered"
	}
	raw, err := rt.ws.db.GetClientRaw(client.ID)
	if err != nil || raw == nil {
		return "plan_unavailable"
	}
	raw.AllowedIPs = []string{}
	if err := rt.ws.db.SaveClient(*raw); err != nil {
		return "plan_unavailable"
	}
	if rt.ws.clients != nil {
		rt.ws.clients.Reload()
	}
	rt.ws.bumpAllGatewayConfigs(rt.now)
	return ""
}

// registerSubIP registers the request IP (never a buyer-typed one)
// after checking the registration secret, like the portal. In
// no-password mode the authenticated mini-app session alone
// authorizes it and any secret field is ignored.
func (rt *salesBotRuntime) registerSubIP(u *salesBotUser, clientID, secret, ip, action string) string {
	_, client := rt.ownSubClient(u, clientID)
	if client == nil {
		return "no_sub"
	}
	noPassword := rt.ws.ipRegisterNoPassword()
	if !noPassword && strings.TrimSpace(secret) == "" {
		return "secret_required"
	}
	if net.ParseIP(ip) == nil {
		return "ip_invalid"
	}
	if action == "delete" {
		if len(client.AllowedIPs) == 0 {
			return "ip_not_registered"
		}
		// Secret still required for delete (password mode).
		if !noPassword && client.RegisterSecret != secret {
			return "secret_invalid"
		}
		return rt.resetSubIP(u, clientID)
	}
	if action == "replace" {
		if !noPassword && client.RegisterSecret != secret {
			return "secret_invalid"
		}
		if code := rt.resetSubIP(u, clientID); code != "" && code != "ip_not_registered" {
			return code
		}
	}
	var regErr error
	if noPassword {
		_, _, regErr = rt.ws.db.RegisterIPForClient(client.ID, ip)
	} else {
		_, _, regErr = rt.ws.db.RegisterIPForClientSecret(client.ID, secret, ip)
	}
	if regErr != nil {
		err := regErr
		switch {
		case strings.Contains(err.Error(), "duplicate") || strings.Contains(err.Error(), "already bound"):
			return "ip_conflict"
		case strings.Contains(err.Error(), "expired"):
			return "sub_expired"
		case strings.Contains(err.Error(), "suspended") || strings.Contains(err.Error(), "quota"):
			return "sub_inactive"
		default:
			return "secret_invalid"
		}
	}
	if rt.ws.clients != nil {
		rt.ws.clients.Reload()
	}
	rt.ws.bumpAllGatewayConfigs(rt.now)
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
		sub.AutoRenew = false
		sub.AutoRenewMaxAmount = 0
		sub.UpdatedAt = rt.now
		rt.saveState()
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
	sub.AutoRenew = true
	sub.AutoRenewMaxAmount = price
	sub.UpdatedAt = rt.now
	rt.saveState()
	return ""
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
		if client == nil || client.ExpiresAt.IsZero() {
			continue
		}
		expiry := client.ExpiresAt.Unix()
		if expiry > rt.now+86400 || expiry < rt.now-7*86400 {
			continue
		}
		if sub.AutoRenewClaimExpiry == expiry {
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
		// Claim this expiry before charging.
		sub.AutoRenewClaimExpiry = expiry
		sub.UpdatedAt = rt.now
		if err := rt.saveState(); err != nil {
			sub.AutoRenewClaimExpiry = 0
			continue
		}
		order, _, _, err := rt.createPlanOrder(u, "renewal", plan, sub.PanelClientID, "", "wallet", "", "")
		if err != nil || order == nil || order.Status != "approved" {
			// Release the claim so a later run can retry inside
			// the window; createPlanOrder itself is atomic.
			sub.AutoRenewClaimExpiry = 0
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
