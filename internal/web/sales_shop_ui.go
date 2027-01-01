package web

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"whiteprivatedns/internal/service"
)

// Buyer-facing shop screens and callback/session routing. The admin
// side lives in sales_shop_admin.go; money logic in sales_shop.go.

func (rt *salesBotRuntime) showWallet(chatID int64, lang string, u *salesBotUser) {
	rt.markEffect("wallet")
	u.clearSession()
	rt.sendBanner(chatID, "wallet")
	lines := []string{
		rt.introLine("wallet_intro") + shopText(lang, "👛 <b>کیف پول</b>", "👛 <b>Wallet</b>"), "",
	}
	// Account layout from the web panel: order/hide profile fields.
	{
		subs, orders, invited := 0, 0, 0
		for _, sub := range rt.state.Subscriptions {
			if sub.TelegramUserID == u.ID {
				subs++
			}
		}
		for _, o := range rt.state.Orders {
			if o.TelegramUserID == u.ID {
				orders++
			}
		}
		for _, other := range rt.state.Users {
			if other != nil && other.ReferrerID == u.ID {
				invited++
			}
		}
		fields := map[string]string{
			"id":            fmt.Sprintf("🆔 <code>%d</code>", u.ID),
			"referral_code": fmt.Sprintf("%s: <code>%s</code>", shopText(lang, "کد دعوت", "Referral code"), sbEsc(u.RefCode)),
			"username":      fmt.Sprintf("%s: %s", shopText(lang, "نام کاربری", "Username"), sbEsc(u.Username)),
			"subs":          fmt.Sprintf("%s: <b>%d</b>", shopText(lang, "اشتراک‌ها", "Subscriptions"), subs),
			"orders":        fmt.Sprintf("%s: <b>%d</b>", shopText(lang, "سفارش‌ها", "Orders"), orders),
			"invited":       fmt.Sprintf("%s: <b>%d</b>", shopText(lang, "زیرمجموعه‌ها", "Invitees"), invited),
			"balance":       fmt.Sprintf("%s: <b>%s</b>", shopText(lang, "موجودی", "Balance"), sbFormatPrice(u.WalletBalance, lang)),
		}
		layout := rt.shop().ProfileLayout
		order := layout.Order
		if len(order) == 0 {
			order = []string{"balance"}
		}
		hidden := map[string]bool{}
		for _, h := range layout.Hidden {
			hidden[h] = true
		}
		for _, k := range order {
			if hidden[k] || k == "transactions" {
				continue
			}
			if line, ok := fields[k]; ok && !strings.HasSuffix(line, "<code></code>") {
				lines = append(lines, line)
			}
		}
		if len(lines) == 2 {
			lines = append(lines, fields["balance"])
		}
	}
	if !rt.walletEnabled() {
		lines = append(lines, "", shopText(lang,
			"شارژ و پرداخت با کیف پول در حال حاضر غیرفعال است.",
			"Wallet top-up and payment are currently disabled."))
	}
	txnsHidden := false
	for _, h := range rt.shop().ProfileLayout.Hidden {
		if h == "transactions" {
			txnsHidden = true
		}
	}
	if txns := rt.walletTxnsFor(u.ID, 5); len(txns) > 0 && !txnsHidden {
		lines = append(lines, "", shopText(lang, "<b>آخرین تراکنش‌ها:</b>", "<b>Recent transactions:</b>"))
		for _, txn := range txns {
			sign := "+"
			if txn.Delta < 0 {
				sign = "−"
			}
			lines = append(lines, fmt.Sprintf("• %s: %s%s · %s",
				walletTxnLabel(txn.Kind, lang), sign,
				sbFormatPrice(abs64(txn.Delta), lang), sbFmtDate(txn.CreatedAt)))
		}
	}
	rows := [][]map[string]any{}
	if rt.ws.panelSellEnabled() {
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "🖥 پنل من / خرید پنل", "🖥 My panel / Buy panel"), "menu:panel"),
		})
	}
	if rt.walletEnabled() {
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "➕ شارژ کیف پول", "➕ Top up wallet"), "wallet:topup"),
			kbButton(shopText(lang, "🎁 کد هدیه", "🎁 Gift code"), "wallet:gift"),
		})
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "↔️ انتقال موجودی", "↔️ Transfer balance"), "wallet:transfer"),
		})
	}
	if appURL := rt.miniAppURL(); appURL != "" {
		rows = append(rows, []map[string]any{
			{"text": sbTr(lang, "menu_miniapp"), "web_app": map[string]any{"url": appURL}},
		})
	} else {
		lines = append(lines, "", shopText(lang, shopNoDomainFA, shopNoDomainEN))
	}
	rows = append(rows, sbMainRow(lang))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func abs64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}

func (rt *salesBotRuntime) showReferral(chatID int64, lang string, u *salesBotUser) {
	rt.markEffect("referral")
	u.clearSession()
	rt.sendBanner(chatID, "referral")
	invited, earned := rt.referralStats(u.ID)
	percent := rt.shop().ReferralPercent
	link := rt.referralLink(u)
	lines := []string{
		rt.introLine("referral_intro") + shopText(lang, "👥 <b>زیرمجموعه‌گیری</b>", "👥 <b>Invite friends</b>"), "",
	}
	if percent > 0 {
		lines = append(lines, fmt.Sprintf(shopText(lang,
			"از هر خرید زیرمجموعه‌تان <b>%d٪</b> پورسانت به کیف پول شما اضافه می‌شود.",
			"You earn <b>%d%%</b> commission to your wallet on every purchase by your invitees."), percent))
	} else {
		lines = append(lines, shopText(lang,
			"لینک دعوت شما اینجاست؛ پورسانت در حال حاضر فعال نیست.",
			"Your invite link is below; commission is not active right now."))
	}
	lines = append(lines, "",
		shopText(lang, "لینک دعوت شما:", "Your invite link:"),
		"<code>"+sbEsc(link)+"</code>", "",
		fmt.Sprintf("%s: <b>%d</b> · %s: <b>%s</b>",
			shopText(lang, "زیرمجموعه", "Invitees"), invited,
			shopText(lang, "پورسانت گرفته‌شده", "Commission earned"),
			sbFormatPrice(earned, lang)))
	rows := [][]map[string]any{}
	if len([]rune(link)) <= 256 {
		rows = append(rows, []map[string]any{
			kbCopyButton(shopText(lang, "📋 کپی لینک دعوت", "📋 Copy invite link"), link),
		})
	}
	rows = append(rows, sbMainRow(lang))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

// --- pay choice -----------------------------------------------------------------

// payChoiceNeeded: the buyer picks how to pay only when there is a
// real choice — wallet can cover it, a split wallet+external
// payment is possible, online payment is configured, or the due is
// zero. Card-only shops with an empty wallet keep the original
// screen.
func (rt *salesBotRuntime) payChoiceNeeded(u *salesBotUser, plan service.SalesPlan) bool {
	due := plan.Price - rt.sessionDiscount(u.Session, plan.Price)
	if due == 0 {
		return true
	}
	if rt.walletEnabled() && u.WalletBalance >= due {
		return true
	}
	if len(rt.enabledGateways()) > 0 && rt.ws.salesPublicOrigin() != "" {
		return true
	}
	// Split wallet+card is a real choice even without a gateway.
	return rt.walletEnabled() && u.WalletBalance > 0 && u.WalletBalance < due &&
		sbValidCard(rt.cfg.CardNumber)
}

// splitShareLines renders the two shares of a split payment for the
// buyer: wallet share debited at order creation, external share
// still to pay by gateway/card.
func splitShareLines(lang string, total, walletShare int64) []string {
	return []string{
		fmt.Sprintf("%s: <b>%s</b>", shopText(lang, "مبلغ کل", "Total"),
			sbFormatPrice(total, lang)),
		fmt.Sprintf("👛 %s: <b>%s</b>", shopText(lang, "سهم کیف پول", "Wallet share"),
			sbFormatPrice(walletShare, lang)),
		fmt.Sprintf("💳 %s: <b>%s</b>", shopText(lang, "باقی‌مانده برای پرداخت", "Remaining to pay"),
			sbFormatPrice(total-walletShare, lang)),
	}
}

func (rt *salesBotRuntime) showPayChoice(chatID int64, lang string, u *salesBotUser, plan service.SalesPlan) {
	rt.markEffect("buy_dns")
	due := plan.Price - rt.sessionDiscount(u.Session, plan.Price)
	lines := []string{
		shopText(lang, "💳 <b>پرداخت</b>", "💳 <b>Payment</b>"), "",
		fmt.Sprintf("%s: <b>%s</b>", sbTr(lang, "amount_due"), sbFormatPrice(due, lang)),
	}
	rows := [][]map[string]any{}
	if due == 0 {
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "🎉 فعال‌سازی رایگان", "🎉 Activate for free"), "paymethod:free"),
		})
	} else {
		// Split payment: part of the due sits in the wallet, the
		// rest is collected online/by card. The pure external
		// options stay, so the buyer may keep the balance.
		split := rt.walletEnabled() && u.WalletBalance > 0 && u.WalletBalance < due
		share := splitWalletShare(u.WalletBalance, due)
		if split {
			lines = append(lines, "",
				shopText(lang, "👛 <b>پرداخت ترکیبی</b> — بخشی از کیف پول، باقی‌مانده آنلاین یا کارت‌به‌کارت:",
					"👛 <b>Split payment</b> — part from your wallet, the rest online or by card:"))
			lines = append(lines, splitShareLines(lang, due, share)...)
		}
		if rt.walletEnabled() && u.WalletBalance >= due {
			rows = append(rows, []map[string]any{
				kbButton(fmt.Sprintf(shopText(lang, "👛 پرداخت با کیف پول (%s)", "👛 Pay with wallet (%s)"),
					sbFormatPrice(u.WalletBalance, lang)), "paymethod:wallet"),
			})
		}
		if rt.ws.salesPublicOrigin() != "" {
			for _, def := range rt.enabledGateways() {
				label := rt.gatewayConfig(def.ID).buyerLabel(def, lang)
				if split {
					rows = append(rows, []map[string]any{
						kbButton(fmt.Sprintf(shopText(lang,
							"👛+🌐 کیف پول + %s (باقی‌مانده %s)",
							"👛+🌐 Wallet + %s (remaining %s)"),
							label, sbFormatPrice(due-share, lang)),
							"paymethod:wallet_online:"+def.ID),
					})
				}
				rows = append(rows, []map[string]any{
					kbButton("🌐 "+label, "paymethod:online:"+def.ID),
				})
			}
		} else if len(rt.enabledGateways()) > 0 {
			lines = append(lines, shopText(lang, shopNoDomainFA, shopNoDomainEN))
		}
		if sbValidCard(rt.cfg.CardNumber) && rt.cardEnabled() {
			if split {
				rows = append(rows, []map[string]any{
					kbButton(fmt.Sprintf(shopText(lang,
						"👛+💳 کیف پول + کارت‌به‌کارت (باقی‌مانده %s)",
						"👛+💳 Wallet + card-to-card (remaining %s)"),
						sbFormatPrice(due-share, lang)), "paymethod:wallet_card"),
				})
			}
			rows = append(rows, []map[string]any{
				kbButton(shopText(lang, "💳 کارت‌به‌کارت", "💳 Card-to-card"), "paymethod:card"),
			})
		}
	}
	rows = append(rows, sbBackCancelRow(lang, "menu:main"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

// finishBotCheckout runs createPlanOrder from the confirm session
// and renders the outcome (delivery already sent by settle).
func (rt *salesBotRuntime) finishBotCheckout(chatID int64, lang string, u *salesBotUser,
	plan service.SalesPlan, payMethod, gatewayID string) {
	kind, clientID, coupon := u.Session.Kind, u.Session.PanelClientID, u.Session.CouponCode
	order, payURL, note, err := rt.createPlanOrder(u, kind, plan, clientID, coupon, payMethod, gatewayID, "")
	u.clearSession()
	if err != nil {
		if ce, ok := err.(*checkoutError); ok {
			rt.presentHTML(chatID, checkoutErrText(lang, ce.code),
				inlineKeyboard(sbMainRow(lang)))
			return
		}
		// Paid but provisioning needs the admin; the buyer is told
		// plainly and the order is already in the admin queue.
		rt.presentHTML(chatID, shopText(lang,
			"✅ پرداخت ثبت شد؛ اشتراک شما در حال آماده‌سازی است و به‌زودی همین‌جا ارسال می‌شود.",
			"✅ Payment recorded; your subscription is being prepared and will arrive here shortly."),
			inlineKeyboard(sbMainRow(lang)))
		return
	}
	if payURL != "" || note != "" {
		text := fmt.Sprintf("%s\n\n%s: <code>%s</code>\n%s: <b>%s</b>",
			shopText(lang, "🌐 <b>پرداخت آنلاین</b>\nبا دکمهٔ زیر پرداخت کنید؛ بعد از پرداخت، اشتراک خودکار همین‌جا ارسال می‌شود.",
				"🌐 <b>Online payment</b>\nPay with the button below; your subscription arrives here automatically after payment."),
			sbTr(lang, "order_code"), sbOrderCode(order.ID),
			sbTr(lang, "amount_due"), sbFormatPrice(orderExternalDue(order), lang))
		if order.WalletUsed > 0 {
			text += "\n\n" + strings.Join(splitShareLines(lang, order.Price, order.WalletUsed), "\n") +
				"\n" + shopText(lang, "سهم کیف پول از موجودی شما کم شد.",
				"The wallet share was deducted from your balance.")
		}
		if note != "" {
			// Adapter-built note (exact payable amount, or the
			// exact-amount card when there is no payment page).
			text += "\n\n" + note
		}
		rows := [][]map[string]any{}
		if payURL != "" {
			rows = append(rows, []map[string]any{
				kbURLButton(shopText(lang, "🌐 پرداخت", "🌐 Pay now"), payURL)})
		}
		rows = append(rows, sbMainRow(lang))
		rt.presentHTML(chatID, text, inlineKeyboard(rows...))
		return
	}
	// Wallet/free: delivery card was already sent by settlePaidOrder.
	rt.presentHTML(chatID, shopText(lang, "✅ سفارش شما انجام شد.", "✅ Your order is complete."),
		inlineKeyboard(
			[]map[string]any{kbButton(sbTr(lang, "menu_subs"), "menu:subs")},
			sbMainRow(lang)))
}

// --- top-up screens ---------------------------------------------------------------

func (rt *salesBotRuntime) showTopupAmounts(chatID int64, lang string, u *salesBotUser) {
	rt.markEffect("topup")
	if !rt.walletEnabled() {
		rt.showWallet(chatID, lang, u)
		return
	}
	rows := [][]map[string]any{}
	amounts := rt.shop().ChargeAmounts
	if len(amounts) == 0 {
		amounts = []int64{50000, 100000, 200000, 500000}
	}
	lo, hi := rt.topupLimits()
	for _, amount := range amounts {
		if amount < lo || amount > hi {
			continue // preset outside the custom limits: not offered
		}
		rows = append(rows, []map[string]any{
			kbButton(sbFormatPrice(amount, lang), "topup:amount:"+strconv.FormatInt(amount, 10)),
		})
	}
	rows = append(rows,
		[]map[string]any{kbButton(shopText(lang, "✏️ مبلغ دلخواه", "✏️ Custom amount"), "topup:custom")},
		sbBackCancelRow(lang, "menu:wallet"))
	rt.presentHTML(chatID, shopText(lang,
		"👛 <b>شارژ کیف پول</b>\nمبلغ شارژ را انتخاب کنید:",
		"👛 <b>Top up wallet</b>\nChoose the amount:"),
		inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) showTopupPayChoice(chatID int64, lang string, u *salesBotUser, amount int64) {
	rt.markEffect("topup")
	u.SessionState = "topup_pay_choice"
	u.Session = salesBotSession{TopupAmount: amount}
	rt.touchSession(u)
	lines := []string{
		shopText(lang, "👛 <b>شارژ کیف پول</b>", "👛 <b>Top up wallet</b>"), "",
		fmt.Sprintf("%s: <b>%s</b>", shopText(lang, "مبلغ شارژ", "Top-up amount"),
			sbFormatPrice(amount, lang)),
	}
	rows := [][]map[string]any{}
	if rt.ws.salesPublicOrigin() != "" {
		for _, def := range rt.enabledGateways() {
			rows = append(rows, []map[string]any{
				kbButton("🌐 "+rt.gatewayConfig(def.ID).buyerLabel(def, lang),
					"topup:online:"+def.ID),
			})
		}
	} else if len(rt.enabledGateways()) > 0 {
		lines = append(lines, shopText(lang, shopNoDomainFA, shopNoDomainEN))
	}
	if sbValidCard(rt.cfg.CardNumber) {
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "💳 کارت‌به‌کارت", "💳 Card-to-card"), "topup:card"),
		})
	}
	if len(rows) == 0 {
		lines = append(lines, sbTr(lang, "card_missing"))
	}
	rows = append(rows, sbBackCancelRow(lang, "menu:wallet"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) showTopupCard(chatID int64, lang string, u *salesBotUser) {
	rt.markEffect("topup")
	amount := u.Session.TopupAmount
	if lo, hi := rt.topupLimits(); amount < lo || amount > hi || !sbValidCard(rt.cfg.CardNumber) {
		rt.presentHTML(chatID, sbTr(lang, "card_missing"), inlineKeyboard(sbMainRow(lang)))
		return
	}
	u.SessionState = "awaiting_topup_receipt"
	rt.touchSession(u)
	lines := []string{
		sbTr(lang, "pay_title"), "",
		fmt.Sprintf("💰 %s: <b>%s</b>", sbTr(lang, "amount_due"), sbFormatPrice(amount, lang)),
		"", sbTr(lang, "card_number") + ":",
		"<code>" + sbEsc(strings.TrimSpace(rt.cfg.CardNumber)) + "</code>",
	}
	if holder := strings.TrimSpace(rt.cfg.CardHolder); holder != "" {
		lines = append(lines, fmt.Sprintf("%s: %s", sbTr(lang, "card_holder"), sbEsc(holder)))
	}
	lines = append(lines, "", sbTr(lang, "receipt_prompt"))
	rows := [][]map[string]any{}
	if card := strings.TrimSpace(rt.cfg.CardNumber); len([]rune(card)) <= 256 {
		rows = append(rows, []map[string]any{kbCopyButton(sbTr(lang, "copy_card"), card)})
	}
	rows = append(rows, []map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")})
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

// --- tickets screens ----------------------------------------------------------------

func (rt *salesBotRuntime) showTickets(chatID int64, lang string, u *salesBotUser) {
	rt.markEffect("ticket")
	u.clearSession()
	var mine []*salesTicket
	for _, t := range rt.sortedTickets(false) {
		if t.TelegramUserID == u.ID {
			mine = append(mine, t)
		}
	}
	lines := []string{shopText(lang, "🎫 <b>تیکت‌های من</b>", "🎫 <b>My tickets</b>"), ""}
	if len(mine) == 0 {
		lines = append(lines, shopText(lang, "تیکتی ندارید.", "You have no tickets."))
	}
	rows := [][]map[string]any{
		{kbButton(shopText(lang, "🎫 تیکت جدید", "🎫 New ticket"), "ticket:new")},
	}
	shown := mine
	if len(shown) > 6 {
		shown = shown[:6]
	}
	for _, t := range shown {
		first := ""
		if len(t.Messages) > 0 {
			first = sbTruncateRunes(t.Messages[0].Text, 60)
		}
		lines = append(lines, fmt.Sprintf("#%d · %s · %s", t.ID,
			ticketStatusText(lang, t.Status), sbEsc(first)))
		rows = append(rows, []map[string]any{
			kbButton(fmt.Sprintf("🎫 #%d", t.ID), "ticket:view:"+strconv.FormatInt(t.ID, 10)),
		})
	}
	rows = append(rows, sbMainRow(lang))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) showTicket(chatID int64, lang string, u *salesBotUser, id int64) {
	rt.markEffect("ticket")
	t, ok := rt.state.Tickets[strconv.FormatInt(id, 10)]
	if !ok || t.TelegramUserID != u.ID {
		rt.showTickets(chatID, lang, u)
		return
	}
	rows := [][]map[string]any{}
	if t.Status != "closed" {
		rows = append(rows, []map[string]any{
			kbButton(shopText(lang, "✏️ پاسخ", "✏️ Reply"), "ticket:reply:"+strconv.FormatInt(id, 10)),
			kbButton(shopText(lang, "🔒 بستن تیکت", "🔒 Close ticket"), "ticket:close:"+strconv.FormatInt(id, 10)),
		})
	}
	rows = append(rows, []map[string]any{
		kbButton(sbTr(lang, "menu_tickets"), "menu:tickets"),
	}, sbMainRow(lang))
	rt.presentHTML(chatID, rt.ticketCard(lang, t, false), inlineKeyboard(rows...))
}

// --- callback + session routing -------------------------------------------------------

// shopCallback handles shop buyer callbacks; false = not ours.
func (rt *salesBotRuntime) shopCallback(chatID int64, lang string, u *salesBotUser, cb *tgCallback, data string) bool {
	if rt.panelCallback(chatID, lang, u, cb, data) {
		return true
	}
	answer := func() { rt.answerCallback(cb.ID, "") }
	// Feature gates also bind legacy buttons already sitting in
	// chats: a disabled section stays disabled however it is opened.
	gate := ""
	switch {
	case data == "menu:wallet" || strings.HasPrefix(data, "wallet:") || strings.HasPrefix(data, "topup:"):
		gate = "wallet"
	case data == "menu:referral":
		gate = "referral"
	case data == "menu:tickets" || strings.HasPrefix(data, "ticket:"):
		gate = "tickets"
	}
	if gate != "" && !rt.featureOn(gate) {
		answer()
		rt.presentHTML(chatID, shopText(lang, "این بخش در حال حاضر غیرفعال است.", "This section is currently disabled."), inlineKeyboard(sbMainRow(lang)))
		return true
	}
	switch {
	case data == "menu:wallet":
		answer()
		rt.showWallet(chatID, lang, u)
	case data == "menu:referral":
		answer()
		rt.showReferral(chatID, lang, u)
	case data == "menu:tickets":
		answer()
		rt.showTickets(chatID, lang, u)
	case data == "wallet:topup":
		answer()
		rt.showTopupAmounts(chatID, lang, u)
	case data == "wallet:transfer":
		answer()
		u.SessionState = "awaiting_transfer"
		u.Session = salesBotSession{}
		rt.touchSession(u)
		rt.presentHTML(chatID, shopText(lang,
			"↔️ <b>انتقال موجودی</b>\nآیدی عددی گیرنده و مبلغ را بفرستید؛ مثال: <code>123456789 50000</code>\nگیرنده باید قبلاً همین ربات را استارت کرده باشد.",
			"↔️ <b>Transfer balance</b>\nSend recipient numeric id and amount; e.g. <code>123456789 50000</code>\nThe recipient must have started this bot."),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
	case strings.HasPrefix(data, "wallet:transfer:confirm:"):
		answer()
		nonce := strings.TrimPrefix(data, "wallet:transfer:confirm:")
		if u.SessionState != "transfer_confirm" || nonce == "" || nonce != u.Session.TransferNonce {
			rt.showWallet(chatID, lang, u)
			return true
		}
		target, amount := u.Session.TransferTargetID, u.Session.TopupAmount
		u.clearSession()
		if code := rt.transferWalletBalance(u, target, amount); code != "" {
			rt.presentHTML(chatID, "⚠️ "+checkoutErrText(lang, code), inlineKeyboard(sbMainRow(lang)))
			return true
		}
		rt.presentHTML(chatID, fmt.Sprintf(shopText(lang,
			"✅ انتقال انجام شد. موجودی: <b>%s</b>", "✅ Transfer done. Balance: <b>%s</b>"),
			sbFormatPrice(u.WalletBalance, lang)), inlineKeyboard(sbMainRow(lang)))
	case strings.HasPrefix(data, "autorenew:") && !strings.HasPrefix(data, "autorenew:confirm:"):
		answer()
		clientID := strings.TrimPrefix(data, "autorenew:")
		sub, client := rt.ownSubClient(u, clientID)
		if sub == nil {
			rt.showSubscriptions(chatID, lang, u.ID)
			return true
		}
		if sub.AutoRenew {
			if code := rt.setAutoRenew(u, clientID, false, 0); code != "" {
				rt.presentHTML(chatID, "⚠️ "+checkoutErrText(lang, code),
					inlineKeyboard(sbMainRow(lang)))
				return true
			}
			rt.presentHTML(chatID, shopText(lang, "تمدید خودکار خاموش شد.", "Auto-renew turned off."),
				inlineKeyboard(sbMainRow(lang)))
			return true
		}
		_, price, ok := rt.autoRenewPrice(u, sub)
		if !ok || client.ExpiresAt.IsZero() {
			rt.presentHTML(chatID, shopText(lang, "تمدید خودکار برای این اشتراک ممکن نیست.", "Auto-renew is not available for this subscription."),
				inlineKeyboard(sbMainRow(lang)))
			return true
		}
		u.SessionState = "autorenew_confirm"
		u.Session = salesBotSession{PanelClientID: clientID, TopupAmount: price, TransferNonce: sbRandomHex(12)}
		rt.touchSession(u)
		rt.presentHTML(chatID, fmt.Sprintf(shopText(lang,
			"🔁 <b>تمدید خودکار</b>\nنزدیک انقضا مبلغ <b>%s</b> از کیف پول کم و اشتراک تمدید می‌شود. اگر قیمت از این مبلغ بیشتر شود، تمدید خودکار متوقف می‌شود و مبلغی کم نمی‌شود. تأیید می‌کنید؟",
			"🔁 <b>Auto-renew</b>\nNear expiry <b>%s</b> is charged from your wallet and the subscription renews. If the price rises above this, auto-renew stops and nothing is charged. Confirm?"),
			sbFormatPrice(price, lang)),
			inlineKeyboard([]map[string]any{
				kbButton(shopText(lang, "✅ تأیید", "✅ Confirm"), "autorenew:confirm:"+u.Session.TransferNonce),
				kbButton(sbTr(lang, "cancel"), "cancel"),
			}))
	case strings.HasPrefix(data, "autorenew:confirm:"):
		answer()
		nonce := strings.TrimPrefix(data, "autorenew:confirm:")
		if u.SessionState != "autorenew_confirm" || nonce != u.Session.TransferNonce {
			rt.showSubscriptions(chatID, lang, u.ID)
			return true
		}
		clientID, price := u.Session.PanelClientID, u.Session.TopupAmount
		u.clearSession()
		if code := rt.setAutoRenew(u, clientID, true, price); code != "" {
			rt.presentHTML(chatID, "⚠️ "+checkoutErrText(lang, code), inlineKeyboard(sbMainRow(lang)))
			return true
		}
		rt.presentHTML(chatID, shopText(lang, "✅ تمدید خودکار روشن شد.", "✅ Auto-renew turned on."),
			inlineKeyboard(sbMainRow(lang)))
	case data == "wallet:gift":
		answer()
		u.SessionState = "awaiting_gift"
		u.Session = salesBotSession{}
		rt.touchSession(u)
		rt.presentHTML(chatID, shopText(lang,
			"🎁 <b>کد هدیه</b>\nکد را بفرستید تا مبلغش به کیف پول شما اضافه شود.",
			"🎁 <b>Gift code</b>\nSend the code and its amount lands in your wallet."),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
	case strings.HasPrefix(data, "topup:amount:"):
		answer()
		amount, _ := strconv.ParseInt(strings.TrimPrefix(data, "topup:amount:"), 10, 64)
		if lo, hi := rt.topupLimits(); amount < lo || amount > hi {
			rt.showTopupAmounts(chatID, lang, u)
			return true
		}
		rt.showTopupPayChoice(chatID, lang, u, amount)
	case data == "topup:custom":
		answer()
		u.SessionState = "awaiting_topup_amount"
		u.Session = salesBotSession{}
		rt.touchSession(u)
		lo, hi := rt.topupLimits()
		rt.presentHTML(chatID, shopText(lang,
			fmt.Sprintf("مبلغ شارژ را به تومان بفرستید (بین %s تا %s).",
				sbFormatPrice(lo, lang), sbFormatPrice(hi, lang)),
			fmt.Sprintf("Send the top-up amount in Toman (between %s and %s).",
				sbFormatPrice(lo, lang), sbFormatPrice(hi, lang))),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
	case data == "topup:card":
		answer()
		if u.SessionState != "topup_pay_choice" {
			rt.showWallet(chatID, lang, u)
			return true
		}
		rt.showTopupCard(chatID, lang, u)
	case strings.HasPrefix(data, "topup:online:"):
		answer()
		if u.SessionState != "topup_pay_choice" {
			rt.showWallet(chatID, lang, u)
			return true
		}
		amount := u.Session.TopupAmount
		order, payURL, note, err := rt.createTopupOrder(u, amount, "online",
			strings.TrimPrefix(data, "topup:online:"), "")
		u.clearSession()
		if err != nil {
			code := "online_unavailable"
			if ce, ok := err.(*checkoutError); ok {
				code = ce.code
			}
			rt.presentHTML(chatID, rt.checkoutErrTextRT(lang, code), inlineKeyboard(sbMainRow(lang)))
			return true
		}
		text := fmt.Sprintf("%s\n\n%s: <code>%s</code>\n%s: <b>%s</b>",
			shopText(lang, "🌐 <b>پرداخت آنلاین</b>\nبا دکمهٔ زیر پرداخت کنید؛ کیف پول بعد از پرداخت خودکار شارژ می‌شود.",
				"🌐 <b>Online payment</b>\nPay with the button below; your wallet is credited automatically after payment."),
			sbTr(lang, "order_code"), sbOrderCode(order.ID),
			shopText(lang, "مبلغ شارژ", "Top-up amount"), sbFormatPrice(order.Price, lang))
		if note != "" {
			text += "\n\n" + note
		}
		rows := [][]map[string]any{}
		if payURL != "" {
			rows = append(rows, []map[string]any{
				kbURLButton(shopText(lang, "🌐 پرداخت", "🌐 Pay now"), payURL)})
		}
		rows = append(rows, sbMainRow(lang))
		rt.presentHTML(chatID, text, inlineKeyboard(rows...))
	case data == "coupon:enter":
		answer()
		if u.SessionState != "awaiting_confirm" {
			rt.showMenu(chatID, lang, u.ID, "")
			return true
		}
		u.SessionState = "awaiting_coupon"
		rt.touchSession(u)
		rt.presentHTML(chatID, shopText(lang,
			"🎟 کد تخفیف را بفرستید.", "🎟 Send your discount code."),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
	case data == "coupon:clear":
		answer()
		u.Session.CouponCode = ""
		if plan, ok := rt.planByID(u.Session.PlanID); ok && u.SessionState == "awaiting_confirm" {
			rt.askConfirm(chatID, lang, u, plan)
		} else {
			rt.showMenu(chatID, lang, u.ID, "")
		}
	case strings.HasPrefix(data, "paymethod:"):
		answer()
		plan, ok := rt.planByID(u.Session.PlanID)
		if !ok || u.SessionState != "awaiting_confirm" {
			rt.presentHTML(chatID, sbTr(lang, "stale_button"), inlineKeyboard(sbMainRow(lang)))
			return true
		}
		method := strings.TrimPrefix(data, "paymethod:")
		switch {
		case method == "card" || method == "wallet_card":
			// The card screen quotes the split share; it is debited
			// only when the receipt creates the order.
			u.Session.PayMethod = method
			rt.showPayment(chatID, lang, u, plan)
		case method == "wallet" || method == "free":
			rt.finishBotCheckout(chatID, lang, u, plan, method, "")
		case strings.HasPrefix(method, "online:"):
			rt.finishBotCheckout(chatID, lang, u, plan, "online", strings.TrimPrefix(method, "online:"))
		case strings.HasPrefix(method, "wallet_online:"):
			rt.finishBotCheckout(chatID, lang, u, plan, "wallet_online", strings.TrimPrefix(method, "wallet_online:"))
		default:
			rt.showPayChoice(chatID, lang, u, plan)
		}
	case data == "ticket:new":
		answer()
		if !rt.featureOn("tickets") {
			rt.showSupport(chatID, lang, u)
			return true
		}
		if depts := rt.shop().TicketDepartments; len(depts) > 0 {
			rows := [][]map[string]any{}
			for i, d := range depts {
				rows = append(rows, []map[string]any{kbButton("🎫 "+d, "ticket:dept:"+strconv.Itoa(i))})
			}
			rows = append(rows, sbMainRow(lang))
			rt.presentHTML(chatID, shopText(lang, "🎫 دپارتمان تیکت را انتخاب کنید:", "🎫 Pick a ticket department:"),
				inlineKeyboard(rows...))
			return true
		}
		u.SessionState = "awaiting_ticket"
		u.Session = salesBotSession{}
		rt.touchSession(u)
		rt.presentHTML(chatID, shopText(lang,
			"🎫 <b>تیکت جدید</b>\nمشکل یا سؤال‌تان را در یک پیام بنویسید؛ پاسخ همین‌جا می‌آید.",
			"🎫 <b>New ticket</b>\nWrite your issue in one message; the reply arrives here."),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
	case strings.HasPrefix(data, "ticket:dept:"):
		answer()
		idx, _ := strconv.Atoi(strings.TrimPrefix(data, "ticket:dept:"))
		dept := ""
		if idx >= 0 && idx < len(rt.shop().TicketDepartments) {
			dept = rt.shop().TicketDepartments[idx]
		}
		u.SessionState = "awaiting_ticket"
		u.Session = salesBotSession{AdminTarget: dept}
		rt.touchSession(u)
		rt.presentHTML(chatID, shopText(lang,
			"🎫 <b>تیکت جدید</b>\nمشکل یا سؤال‌تان را در یک پیام بنویسید؛ پاسخ همین‌جا می‌آید.",
			"🎫 <b>New ticket</b>\nWrite your issue in one message; the reply arrives here."),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
	case strings.HasPrefix(data, "ticket:view:"):
		answer()
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "ticket:view:"), 10, 64)
		rt.showTicket(chatID, lang, u, id)
	case strings.HasPrefix(data, "ticket:reply:"):
		answer()
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "ticket:reply:"), 10, 64)
		t, ok := rt.state.Tickets[strconv.FormatInt(id, 10)]
		if !ok || t.TelegramUserID != u.ID || t.Status == "closed" {
			rt.showTickets(chatID, lang, u)
			return true
		}
		u.SessionState = "awaiting_ticket_reply"
		u.Session = salesBotSession{TicketID: id}
		rt.touchSession(u)
		rt.presentHTML(chatID, shopText(lang,
			fmt.Sprintf("✏️ پاسخ تیکت #%d را بفرستید.", id),
			fmt.Sprintf("✏️ Send your reply to ticket #%d.", id)),
			inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
	case strings.HasPrefix(data, "ticket:close:"):
		answer()
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "ticket:close:"), 10, 64)
		if t, ok := rt.state.Tickets[strconv.FormatInt(id, 10)]; ok && t.TelegramUserID == u.ID {
			t.Status = "closed"
			t.UpdatedAt = rt.now
			rt.saveState()
		}
		rt.showTickets(chatID, lang, u)
	default:
		return false
	}
	return true
}

// shopSessionMessage handles typed steps of shop flows.
func (rt *salesBotRuntime) shopSessionMessage(chatID int64, lang string, u *salesBotUser, msg *tgMessage, text string) {
	if rt.panelSessionMessage(chatID, lang, u, msg, text) {
		return
	}
	switch u.SessionState {
	case "awaiting_coupon":
		plan, ok := rt.planByID(u.Session.PlanID)
		if !ok {
			u.clearSession()
			rt.showMenu(chatID, lang, u.ID, "")
			return
		}
		code := normalizeCouponCode(text)
		discount, reason := rt.couponDiscountFor(code, plan.Price, u.ID)
		u.SessionState = "awaiting_confirm"
		if reason != "" {
			_ = rt.sendHTML(chatID, "⚠️ "+couponReasonText(lang, reason), nil)
			rt.editMsgID = 0
		} else {
			u.Session.CouponCode = code
			_ = rt.sendHTML(chatID, fmt.Sprintf("🎟 %s: −%s",
				shopText(lang, "کد تخفیف اعمال شد", "Discount applied"),
				sbFormatPrice(discount, lang)), nil)
			rt.editMsgID = 0
		}
		rt.askConfirm(chatID, lang, u, plan)
	case "awaiting_gift":
		amount, reason := rt.redeemGift(u, text)
		u.clearSession()
		if reason != "" {
			msgText := couponReasonText(lang, reason)
			if reason == "is_discount" {
				msgText = shopText(lang, "این کد تخفیف است؛ هنگام خرید واردش کنید.", "This is a discount code; enter it at checkout.")
			}
			rt.presentHTML(chatID, "⚠️ "+msgText, inlineKeyboard(sbMainRow(lang)))
			return
		}
		rt.presentHTML(chatID, fmt.Sprintf("%s\n\n%s: <b>%s</b>\n%s: <b>%s</b>",
			shopText(lang, "🎁 <b>کد هدیه اعمال شد.</b>", "🎁 <b>Gift code redeemed.</b>"),
			shopText(lang, "مبلغ هدیه", "Gift amount"), sbFormatPrice(amount, lang),
			shopText(lang, "موجودی کیف پول", "Wallet balance"), sbFormatPrice(u.WalletBalance, lang)),
			inlineKeyboard(
				[]map[string]any{kbButton(sbTr(lang, "menu_buy"), "menu:buy")},
				sbMainRow(lang)))
	case "awaiting_transfer":
		fields := strings.Fields(text)
		var target, amount int64
		var ok bool
		if len(fields) == 2 {
			target, _ = strconv.ParseInt(fields[0], 10, 64)
			amount, ok = sbParseAmount(fields[1])
		}
		if !ok || target == 0 || amount <= 0 || amount > 10000000000 || target == u.ID {
			rt.presentHTML(chatID, shopText(lang,
				"⚠️ قالب درست: <code>آیدی گیرنده مبلغ</code>", "⚠️ Format: <code>recipient_id amount</code>"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		if _, exists := rt.state.Users[strconv.FormatInt(target, 10)]; !exists {
			rt.presentHTML(chatID, shopText(lang,
				"⚠️ گیرنده هنوز این ربات را استارت نکرده است.", "⚠️ The recipient has not started this bot yet."),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		u.SessionState = "transfer_confirm"
		u.Session = salesBotSession{TransferTargetID: target, TopupAmount: amount, TransferNonce: sbRandomHex(12)}
		rt.touchSession(u)
		rt.presentHTML(chatID, fmt.Sprintf(shopText(lang,
			"↔️ انتقال <b>%s</b> به کاربر <code>%d</code>؟", "↔️ Transfer <b>%s</b> to user <code>%d</code>?"),
			sbFormatPrice(amount, lang), target),
			inlineKeyboard([]map[string]any{
				kbButton(shopText(lang, "✅ تأیید انتقال", "✅ Confirm transfer"), "wallet:transfer:confirm:"+u.Session.TransferNonce),
				kbButton(sbTr(lang, "cancel"), "cancel"),
			}))
	case "awaiting_topup_amount":
		amount, ok := sbParseAmount(text)
		lo, hi := rt.topupLimits()
		if !ok || amount < lo || amount > hi {
			rt.presentHTML(chatID, "⚠️ "+rt.topupAmountText(lang),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		rt.showTopupPayChoice(chatID, lang, u, amount)
	case "awaiting_topup_receipt":
		receipt := text
		if receipt == "" {
			receipt = strings.TrimSpace(msg.Caption)
		}
		fileID, fileKind, rejectedDoc := receiptFileFromMessage(msg)
		if rejectedDoc {
			rt.presentHTML(chatID, sbTr(lang, "receipt_image_only"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		if receipt == "" && fileID == "" {
			rt.presentHTML(chatID, sbTr(lang, "receipt_prompt"),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		amount := u.Session.TopupAmount
		if receipt == "" {
			receipt = sbTr(lang, "receipt_photo")
		}
		order, _, note, err := rt.createTopupOrder(u, amount, "card", "", receipt, fileID, fileKind)
		u.clearSession()
		if err != nil {
			code := "amount_invalid"
			if ce, ok := err.(*checkoutError); ok {
				code = ce.code
			}
			rt.presentHTML(chatID, rt.checkoutErrTextRT(lang, code), inlineKeyboard(sbMainRow(lang)))
			return
		}
		text := fmt.Sprintf("%s\n\n%s: <code>%s</code>",
			shopText(lang, "⏳ <b>درخواست شارژ ثبت شد</b>\nبعد از بررسی رسید، کیف پول شما شارژ می‌شود.",
				"⏳ <b>Top-up registered</b>\nYour wallet is credited after the receipt is checked."),
			sbTr(lang, "order_code"), sbOrderCode(order.ID))
		if note != "" {
			text += "\n\n" + receiptNotifyWarning(lang)
		}
		rt.presentHTML(chatID, text, inlineKeyboard(sbMainRow(lang)))
	case "awaiting_ticket":
		body := text
		if body == "" {
			body = strings.TrimSpace(msg.Caption)
		}
		if body == "" {
			rt.presentHTML(chatID, shopText(lang, "متن تیکت را بفرستید.", "Send the ticket text."),
				inlineKeyboard([]map[string]any{kbButton(sbTr(lang, "cancel"), "cancel")}))
			return
		}
		recent := 0
		for _, t := range rt.state.Tickets {
			if t.TelegramUserID == u.ID && t.CreatedAt > rt.now-3600 {
				recent++
			}
		}
		dept := u.Session.AdminTarget
		u.clearSession()
		if recent >= 5 {
			rt.presentHTML(chatID, sbTr(lang, "duplicate_order"), inlineKeyboard(sbMainRow(lang)))
			return
		}
		t, err := rt.createTicketDeptErr(u, sbTruncateRunes(body, 2000), dept)
		if err != nil {
			code := "plan_unavailable"
			if errors.Is(err, errTicketOpenLimit) {
				code = "ticket_open_limit"
			}
			rt.presentHTML(chatID, checkoutErrText(lang, code), inlineKeyboard(sbMainRow(lang)))
			return
		}
		rt.markEffect("ticket")
		rt.presentHTML(chatID, fmt.Sprintf(shopText(lang,
			"🎫 تیکت #%d ثبت شد؛ پاسخ همین‌جا می‌آید.", "🎫 Ticket #%d created; the reply arrives here."), t.ID),
			inlineKeyboard(
				[]map[string]any{kbButton(sbTr(lang, "menu_tickets"), "menu:tickets")},
				sbMainRow(lang)))
	case "awaiting_ticket_reply":
		id := u.Session.TicketID
		u.clearSession()
		t, ok := rt.state.Tickets[strconv.FormatInt(id, 10)]
		if !ok || t.TelegramUserID != u.ID || t.Status == "closed" || text == "" {
			rt.showTickets(chatID, lang, u)
			return
		}
		if err := appendTicketMessage(t, "buyer", sbTruncateRunes(text, 2000), rt.now); err != nil {
			rt.presentHTML(chatID, checkoutErrText(lang, "ticket_message_limit"), inlineKeyboard(sbMainRow(lang)))
			return
		}
		t.Status = "open"
		rt.saveState()
		rt.ws.emitPublicEvent("ticket.replied", map[string]any{"id": t.ID, "telegram_user_id": t.TelegramUserID, "from": "buyer"})
		rt.notifyAdminTicket(t)
		rt.showTicket(chatID, lang, u, id)
	}
}
