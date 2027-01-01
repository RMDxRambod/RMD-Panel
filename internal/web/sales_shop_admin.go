package web

import (
	"fmt"
	"strconv"
	"strings"
)

// Admin side of the shop layer, inside the bot's existing admin
// dashboard: online-payment configuration, discount/gift codes,
// referral commission, wallet adjustment and tickets. Secrets are
// write-only here — screens show "set/not set", never the value, and
// the message carrying a secret is deleted once stored.

// admSaveFailed reports a state-save failure honestly (round
// 85): the mutation was rolled back in memory by the caller,
// so nothing changed and no success screen/notification may
// follow. Leaving the mutation behind let it persist on a
// later unrelated save — or vanish on restart after the admin
// (and, for wallet adjustments, the buyer) saw success.
func (rt *salesBotRuntime) admSaveFailed(chatID int64, lang, back string) {
	rt.admResult(chatID, lang, admText(lang,
		"⚠️ ذخیره انجام نشد؛ چیزی تغییر نکرد. دوباره تلاش کنید.",
		"⚠️ The change could not be saved; nothing changed. Please try again."), back)
}

func (rt *salesBotRuntime) admShowShop(chatID int64, lang string) {
	shop := rt.shop()
	var walletTotal int64
	for _, u := range rt.state.Users {
		walletTotal += u.WalletBalance
	}
	lines := []string{
		admText(lang, "👛 <b>فروشگاه و پرداخت</b>", "👛 <b>Shop & payments</b>"), "",
		fmt.Sprintf("%s: <b>%s</b> · %s: <b>%d٪</b>",
			admText(lang, "مجموع موجودی کیف پول‌ها", "Total wallet balance"),
			sbFormatPrice(walletTotal, lang),
			admText(lang, "پورسانت زیرمجموعه", "Referral commission"),
			shop.ReferralPercent),
		fmt.Sprintf("%s: <b>%d</b> · %s: <b>%d</b>",
			admText(lang, "کد تخفیف/هدیه", "Discount/gift codes"), len(rt.state.Coupons),
			admText(lang, "تیکت باز", "Open tickets"), rt.openTicketCount()),
		"",
		admText(lang, "<b>پرداخت آنلاین:</b>", "<b>Online payment:</b>"),
	}
	for _, def := range salesGatewayDefs {
		cfg := shop.Gateways[def.ID]
		state := admText(lang, "⚪ خاموش", "⚪ off")
		if cfg != nil && cfg.Enabled && cfg.configured(def) {
			state = admText(lang, "🟢 فعال", "🟢 on")
		} else if cfg != nil && cfg.configured(def) {
			state = admText(lang, "🟡 تنظیم‌شده، خاموش", "🟡 configured, off")
		} else if cfg != nil && cfg.Enabled {
			state = admText(lang, "🔴 ناقص", "🔴 incomplete")
		}
		lines = append(lines, fmt.Sprintf("• %s: %s", def.Label, state))
	}
	if rt.ws.salesPublicOrigin() == "" {
		lines = append(lines, "", "⚠️ "+shopText(lang, shopNoDomainFA, shopNoDomainEN))
	} else {
		lines = append(lines, "", "📱 "+admText(lang,
			"مینی‌اپ فعال است: "+rt.miniAppURL(),
			"Mini app is live: "+rt.miniAppURL()))
	}
	walletState := admText(lang, "🟢 کیف پول فعال", "🟢 Wallet on")
	if shop.WalletDisabled {
		walletState = admText(lang, "⚪ کیف پول خاموش", "⚪ Wallet off")
	}
	lines = append(lines, "", walletState)
	rows := [][]map[string]any{}
	for _, def := range salesGatewayDefs {
		rows = append(rows, []map[string]any{
			kbButton("🌐 "+def.Label, "adm:gw:"+def.ID),
		})
	}
	rows = append(rows,
		[]map[string]any{
			kbButton(admText(lang, "🎟 کدهای تخفیف/هدیه", "🎟 Discount/gift codes"), "adm:coupons"),
			kbButton(admText(lang,
				fmt.Sprintf("🎫 تیکت‌ها (%d)", rt.openTicketCount()),
				fmt.Sprintf("🎫 Tickets (%d)", rt.openTicketCount())), "adm:tickets"),
		},
		[]map[string]any{
			kbButton(admText(lang, "👥 درصد پورسانت", "👥 Commission %"), "adm:commission"),
			kbButton(admText(lang, "👛 شارژ/کسر کیف پول کاربر", "👛 Adjust a wallet"), "adm:walletadj"),
		},
		[]map[string]any{
			kbButton(admText(lang, "🔀 روشن/خاموش کیف پول", "🔀 Toggle wallet"), "adm:wallettoggle"),
		})
	if rt.ws.salesScope == "" {
		// Panel products (master bot only; a reseller bot never
		// sells panels). Same catalogue the web panels edit.
		payg := rt.ws.loadPaygSettings()
		lines = append(lines, "", admText(lang,
			"🖥 <b>محصول‌های پنل:</b>", "🖥 <b>Panel products:</b>"))
		for _, product := range panelProductsOf(payg) {
			state := "🟢"
			if !product.Enabled {
				state = "⚪"
			}
			lines = append(lines, state+" "+sbEsc(panelProductLabel(lang, product, payg)))
		}
		rows = append(rows, []map[string]any{
			kbButton(admText(lang, "🖥 محصول‌های پنل", "🖥 Panel products"), "adm:paneloffer"),
		})
	}
	rows = append(rows, rt.admBackRow(lang, "adm:home"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) admShowGateway(chatID int64, lang, gatewayID string) {
	def, ok := salesGatewayDefByID(gatewayID)
	if !ok {
		rt.admShowShop(chatID, lang)
		return
	}
	cfg := rt.shop().Gateways[gatewayID]
	if cfg == nil {
		cfg = &salesGatewayConfig{Fields: map[string]string{}}
		rt.shop().Gateways[gatewayID] = cfg
	}
	lines := []string{
		"🌐 <b>" + def.Label + "</b>", "",
	}
	for _, f := range def.Fields {
		value := cfg.field(f.Name)
		shown := admText(lang, "تنظیم نشده ⚠️", "not set ⚠️")
		if value != "" {
			if f.Secret {
				shown = admText(lang, "تنظیم شده ✅", "set ✅")
			} else {
				shown = "<code>" + sbEsc(value) + "</code>"
			}
		}
		lines = append(lines, fmt.Sprintf("• %s: %s", admText(lang, f.Label, f.LabelE), shown))
	}
	state := admText(lang, "⚪ خاموش", "⚪ off")
	if cfg.Enabled && cfg.configured(def) {
		state = admText(lang, "🟢 فعال و آمادهٔ فروش", "🟢 on and selling")
	} else if cfg.Enabled {
		state = admText(lang, "🔴 روشن ولی ناقص؛ تا کامل نشود به خریدار نشان داده نمی‌شود",
			"🔴 on but incomplete; hidden from buyers until complete")
	}
	lines = append(lines, "", state)
	if rt.ws.salesPublicOrigin() == "" {
		lines = append(lines, "", "⚠️ "+shopText(lang, shopNoDomainFA, shopNoDomainEN))
	} else if salesPanelWebhookGateways[gatewayID] {
		// Panel-registered webhook gateways (host's
		// PANEL_WEBHOOK_GATEWAYS): no per-order callback, the
		// seller points the gateway panel's webhook at this URL.
		lines = append(lines, "", admText(lang,
			"🔔 آدرس وب‌هوک زیر را در پنل همین درگاه ثبت کنید:\n<code>"+
				sbEsc(rt.gatewayWebhookURL(gatewayID))+"</code>",
			"🔔 Register this webhook URL in the gateway's own panel:\n<code>"+
				sbEsc(rt.gatewayWebhookURL(gatewayID))+"</code>"))
	} else {
		lines = append(lines, "", admText(lang,
			"آدرس برگشت پرداخت خودکار روی دامنهٔ پنل ساخته می‌شود.",
			"The payment return address is built on the panel domain automatically."))
	}
	rows := [][]map[string]any{}
	for _, f := range def.Fields {
		rows = append(rows, []map[string]any{
			kbButton("✏️ "+admText(lang, f.Label, f.LabelE), "adm:gwfield:"+gatewayID+":"+f.Name),
		})
	}
	toggle := admText(lang, "🟢 روشن کردن", "🟢 Turn on")
	if cfg.Enabled {
		toggle = admText(lang, "⚪ خاموش کردن", "⚪ Turn off")
	}
	rows = append(rows,
		[]map[string]any{kbButton(toggle, "adm:gwtoggle:"+gatewayID)},
		rt.admBackRow(lang, "adm:shop"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) admShowCoupons(chatID int64, lang string) {
	coupons := rt.sortedCoupons()
	lines := []string{admText(lang, "🎟 <b>کدهای تخفیف و هدیه</b>", "🎟 <b>Discount & gift codes</b>"), ""}
	if len(coupons) == 0 {
		lines = append(lines, admText(lang, "کدی ساخته نشده است.", "No codes yet."))
	}
	rows := [][]map[string]any{
		{kbButton(admText(lang, "➕ ساخت کد جدید", "➕ New code"), "adm:coupon:new")},
	}
	shown := coupons
	if len(shown) > 8 {
		shown = shown[:8]
	}
	for _, c := range shown {
		kind := map[string]string{
			"percent": admText(lang, fmt.Sprintf("تخفیف %d٪", c.Value), fmt.Sprintf("%d%% off", c.Value)),
			"fixed":   admText(lang, "تخفیف "+sbFormatPrice(c.Value, lang), sbFormatPrice(c.Value, lang)+" off"),
			"gift":    admText(lang, "هدیهٔ "+sbFormatPrice(c.Value, lang), "gift "+sbFormatPrice(c.Value, lang)),
		}[c.Kind]
		uses := fmt.Sprintf("%d", c.UsedCount)
		if c.MaxUses > 0 {
			uses += fmt.Sprintf("/%d", c.MaxUses)
		}
		state := "🟢"
		if !c.Enabled {
			state = "⚪"
		}
		lines = append(lines, fmt.Sprintf("%s <code>%s</code> · %s · %s: %s",
			state, sbEsc(c.Code), kind, admText(lang, "استفاده", "uses"), uses))
		rows = append(rows, []map[string]any{
			kbButton("🔀 "+c.Code, "adm:coupon:toggle:"+c.Code),
			kbButton("🗑 "+c.Code, "adm:coupon:delete:"+c.Code),
		})
	}
	rows = append(rows, rt.admBackRow(lang, "adm:shop"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) admShowTickets(chatID int64, lang string) {
	tickets := rt.sortedTickets(true)
	lines := []string{admText(lang, "🎫 <b>تیکت‌ها</b>", "🎫 <b>Tickets</b>"), ""}
	if len(tickets) == 0 {
		lines = append(lines, admText(lang, "تیکت بازی نیست. 🎉", "No open tickets. 🎉"))
	}
	rows := [][]map[string]any{}
	shown := tickets
	if len(shown) > 8 {
		shown = shown[:8]
	}
	for _, t := range shown {
		last := ""
		if len(t.Messages) > 0 {
			last = sbTruncateRunes(t.Messages[len(t.Messages)-1].Text, 80)
		}
		lines = append(lines, fmt.Sprintf("#%d · %s · 👤 %s\n   💬 %s",
			t.ID, ticketStatusText(lang, t.Status),
			sbEsc(rt.admUserLabel(t.Username, lang)), sbEsc(last)))
		rows = append(rows, []map[string]any{
			kbButton(fmt.Sprintf("🎫 #%d", t.ID), "adm:ticket:"+strconv.FormatInt(t.ID, 10)),
		})
	}
	rows = append(rows, rt.admBackRow(lang, "adm:home"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) admShowTicket(chatID int64, lang string, id int64) {
	t, ok := rt.state.Tickets[strconv.FormatInt(id, 10)]
	if !ok {
		rt.admShowTickets(chatID, lang)
		return
	}
	rows := [][]map[string]any{}
	if t.Status != "closed" {
		rows = append(rows, []map[string]any{
			kbButton(admText(lang, "✏️ پاسخ", "✏️ Reply"), "adm:ticketreply:"+strconv.FormatInt(id, 10)),
			kbButton(admText(lang, "🔒 بستن", "🔒 Close"), "adm:ticketclose:"+strconv.FormatInt(id, 10)),
		})
	}
	rows = append(rows, rt.admBackRow(lang, "adm:tickets"))
	rt.presentHTML(chatID, rt.ticketCard(lang, t, true), inlineKeyboard(rows...))
}

// admShowPanelProducts lists the panel-product catalogue and
// the add flow. Adding a product FIRST asks the model — Pay as
// you go or دستی (Manual) — with neither preselected; the form
// that follows is that model's form.
func (rt *salesBotRuntime) admShowPanelProducts(chatID int64, lang string) {
	payg := rt.ws.loadPaygSettings()
	lines := []string{
		admText(lang, "🖥 <b>محصول‌های پنل</b>", "🖥 <b>Panel products</b>"), "",
	}
	rows := [][]map[string]any{}
	for _, product := range panelProductsOf(payg) {
		state := "🟢"
		if !product.Enabled {
			state = "⚪"
		}
		lines = append(lines, state+" "+sbEsc(panelProductLabel(lang, product, payg)))
		rows = append(rows, []map[string]any{
			kbButton(admText(lang, "🔀 روشن/خاموش", "🔀 Toggle"), "adm:panelproduct:toggle:"+product.ID),
			kbButton(admText(lang, "🗑 حذف", "🗑 Delete"), "adm:panelproduct:delete:"+product.ID),
		})
	}
	lines = append(lines, "", admText(lang,
		"➕ <b>افزودن محصول پنل</b> — اول نوع محصول را انتخاب کنید:",
		"➕ <b>Add a panel product</b> — first pick the product type:"))
	rows = append(rows,
		[]map[string]any{kbButton("Pay as you go", "adm:panelproduct:payg")},
		[]map[string]any{kbButton(admText(lang, "دستی", "Manual"), "adm:panelproduct:manual")},
		// Round 85: the monthly manual model (calendar months +
		// price per user per month) is creatable here too, not
		// only from the web panels / public API.
		[]map[string]any{kbButton(admText(lang,
			"دستی ماهانه (قیمت هر کاربر در ماه)", "Manual monthly (per user/month)"),
			"adm:panelproduct:manual-monthly")},
		rt.admBackRow(lang, "adm:shop"))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

// shopAdminAction routes adm: shop callbacks; false = not ours.
func (rt *salesBotRuntime) shopAdminAction(chatID int64, lang string, u *salesBotUser, data string) bool {
	switch {
	case data == "adm:shop":
		rt.admShowShop(chatID, lang)
	case data == "adm:tickets":
		rt.admShowTickets(chatID, lang)
	case strings.HasPrefix(data, "adm:ticket:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "adm:ticket:"), 10, 64)
		rt.admShowTicket(chatID, lang, id)
	case strings.HasPrefix(data, "adm:ticketclose:"):
		id, _ := strconv.ParseInt(strings.TrimPrefix(data, "adm:ticketclose:"), 10, 64)
		if t, ok := rt.state.Tickets[strconv.FormatInt(id, 10)]; ok {
			prevStatus, prevUpdated := t.Status, t.UpdatedAt
			t.Status = "closed"
			t.UpdatedAt = rt.now
			if err := rt.saveState(); err != nil {
				t.Status, t.UpdatedAt = prevStatus, prevUpdated
				rt.admSaveFailed(chatID, lang, "adm:tickets")
				return true
			}
			buyerLang := rt.langOf(t.TelegramUserID)
			_ = rt.sendHTML(t.TelegramUserID, fmt.Sprintf(shopText(buyerLang,
				"🎫 تیکت #%d بسته شد.", "🎫 Ticket #%d was closed."), id),
				inlineKeyboard(sbMainRow(buyerLang)))
		}
		rt.admShowTickets(chatID, lang)
	case strings.HasPrefix(data, "adm:ticketreply:"):
		id := strings.TrimPrefix(data, "adm:ticketreply:")
		if u == nil {
			rt.admShowTickets(chatID, lang)
			return true
		}
		rt.admStartInput(chatID, lang, u, "ticket_reply", id,
			admText(lang, "✏️ پاسخ تیکت #"+id, "✏️ Reply to ticket #"+id),
			admText(lang, "پاسخ را در یک پیام بفرستید؛ مستقیم برای کاربر ارسال می‌شود.",
				"Send the reply in one message; it goes straight to the user."),
			"adm:tickets")
	case strings.HasPrefix(data, "adm:gw:"):
		rt.admShowGateway(chatID, lang, strings.TrimPrefix(data, "adm:gw:"))
	case strings.HasPrefix(data, "adm:gwtoggle:"):
		id := strings.TrimPrefix(data, "adm:gwtoggle:")
		if cfg := rt.shop().Gateways[id]; cfg != nil {
			prev := *cfg
			setGatewayEnabled(cfg, !cfg.Enabled, rt.now)
			if err := rt.saveState(); err != nil {
				*cfg = prev
				rt.admSaveFailed(chatID, lang, "adm:gw:"+id)
				return true
			}
		}
		rt.admShowGateway(chatID, lang, id)
	case strings.HasPrefix(data, "adm:gwfield:"):
		rest := strings.TrimPrefix(data, "adm:gwfield:")
		parts := strings.SplitN(rest, ":", 2)
		if len(parts) != 2 || u == nil {
			rt.admShowShop(chatID, lang)
			return true
		}
		def, ok := salesGatewayDefByID(parts[0])
		if !ok {
			rt.admShowShop(chatID, lang)
			return true
		}
		label := parts[1]
		for _, f := range def.Fields {
			if f.Name == parts[1] {
				label = admText(lang, f.Label, f.LabelE)
			}
		}
		rt.admStartInput(chatID, lang, u, "gw_field", parts[0]+"|"+parts[1],
			"🌐 "+def.Label+" — "+label,
			admText(lang,
				"مقدار جدید را در یک پیام بفرستید. برای پاک‌کردن، «-» بفرستید. پیام حاوی کلید بعد از ذخیره خودکار حذف می‌شود.",
				"Send the new value in one message. Send \"-\" to clear it. A message carrying a secret is deleted automatically once stored."),
			"adm:gw:"+parts[0])
	case data == "adm:coupons":
		rt.admShowCoupons(chatID, lang)
	case data == "adm:coupon:new":
		rt.presentHTML(chatID, admText(lang,
			"🎟 <b>ساخت کد</b>\nنوع کد را انتخاب کنید:",
			"🎟 <b>New code</b>\nPick the kind:"),
			inlineKeyboard(
				[]map[string]any{kbButton(admText(lang, "٪ تخفیف درصدی", "% Percent discount"), "adm:couponkind:percent")},
				[]map[string]any{kbButton(admText(lang, "💰 تخفیف مبلغی", "💰 Fixed discount"), "adm:couponkind:fixed")},
				[]map[string]any{kbButton(admText(lang, "🎁 کد هدیه (شارژ کیف پول)", "🎁 Gift code (wallet credit)"), "adm:couponkind:gift")},
				rt.admBackRow(lang, "adm:coupons")))
	case strings.HasPrefix(data, "adm:couponkind:"):
		kind := strings.TrimPrefix(data, "adm:couponkind:")
		if u == nil || (kind != "percent" && kind != "fixed" && kind != "gift") {
			rt.admShowCoupons(chatID, lang)
			return true
		}
		rt.admStartInput(chatID, lang, u, "coupon_code", kind,
			admText(lang, "🎟 ساخت کد", "🎟 New code"),
			admText(lang, "مرحلهٔ ۱ از ۴ — متن کد را بفرستید (حروف انگلیسی و عدد، مثل WELCOME10).",
				"Step 1 of 4 — send the code text (letters/digits, e.g. WELCOME10)."),
			"adm:coupons")
	case strings.HasPrefix(data, "adm:coupon:toggle:"):
		code := strings.TrimPrefix(data, "adm:coupon:toggle:")
		if c, ok := rt.state.Coupons[code]; ok {
			c.Enabled = !c.Enabled
			if err := rt.saveState(); err != nil {
				c.Enabled = !c.Enabled
				rt.admSaveFailed(chatID, lang, "adm:coupons")
				return true
			}
		}
		rt.admShowCoupons(chatID, lang)
	case strings.HasPrefix(data, "adm:coupon:delete:"):
		code := strings.TrimPrefix(data, "adm:coupon:delete:")
		prev, existed := rt.state.Coupons[code]
		delete(rt.state.Coupons, code)
		if err := rt.saveState(); err != nil {
			if existed {
				rt.state.Coupons[code] = prev
			}
			rt.admSaveFailed(chatID, lang, "adm:coupons")
			return true
		}
		rt.admShowCoupons(chatID, lang)
	case data == "adm:commission":
		if u == nil {
			rt.admShowShop(chatID, lang)
			return true
		}
		rt.admStartInput(chatID, lang, u, "commission", "",
			admText(lang, "👥 درصد پورسانت زیرمجموعه", "👥 Referral commission %"),
			admText(lang, fmt.Sprintf("درصد فعلی: %d٪\nعدد جدید را بفرستید (۰ تا ۱۰۰). صفر یعنی پورسانت خاموش.",
				rt.shop().ReferralPercent),
				fmt.Sprintf("Current: %d%%\nSend the new percent (0–100). Zero turns commission off.",
					rt.shop().ReferralPercent)),
			"adm:shop")
	case data == "adm:paneloffer":
		if u == nil || rt.ws.salesScope != "" {
			rt.admShowShop(chatID, lang)
			return true
		}
		rt.admShowPanelProducts(chatID, lang)
	case data == "adm:panelproduct:manual-monthly":
		if u == nil || rt.ws.salesScope != "" {
			rt.admShowShop(chatID, lang)
			return true
		}
		rt.admStartInput(chatID, lang, u, "panel_offer_months", "manual-monthly",
			admText(lang, "🖥 افزودن محصول دستی ماهانه", "🖥 Add monthly Manual product"),
			admText(lang,
				"مرحلهٔ ۱ از ۴ — مدت محصول را به ماه تقویمی بفرستید (بیشتر از صفر).",
				"Step 1 of 4 — send the product term in calendar months (more than zero)."),
			"adm:paneloffer")
	case data == "adm:panelproduct:payg" || data == "adm:panelproduct:manual":
		if u == nil || rt.ws.salesScope != "" {
			rt.admShowShop(chatID, lang)
			return true
		}
		mode := strings.TrimPrefix(data, "adm:panelproduct:")
		guideFA := "مرحلهٔ ۱ از ۲ — مدت محصول Pay as you go را به روز بفرستید (۰ یعنی بدون محدودیت زمان، تا وقتی موجودی هست)."
		guideEN := "Step 1 of 2 — send the Pay as you go product duration in days (0 = no fixed duration, while balance remains)."
		if mode == "manual" {
			guideFA = "مرحلهٔ ۱ از ۴ — مدت محصول دستی را به روز بفرستید (بیشتر از صفر)."
			guideEN = "Step 1 of 4 — send the Manual product duration in days (more than zero)."
		}
		rt.admStartInput(chatID, lang, u, "panel_offer_days", mode,
			admText(lang, "🖥 افزودن محصول پنل: "+panelModeLabel(lang, mode),
				"🖥 Add panel product: "+panelModeLabel(lang, mode)),
			admText(lang, guideFA, guideEN),
			"adm:paneloffer")
	case strings.HasPrefix(data, "adm:panelproduct:toggle:") ||
		strings.HasPrefix(data, "adm:panelproduct:delete:"):
		if u == nil || rt.ws.salesScope != "" {
			rt.admShowShop(chatID, lang)
			return true
		}
		payg := rt.ws.loadPaygSettings()
		products := panelProductsOf(payg)
		if strings.HasPrefix(data, "adm:panelproduct:toggle:") {
			id := strings.TrimPrefix(data, "adm:panelproduct:toggle:")
			for i := range products {
				if products[i].ID == id {
					products[i].Enabled = !products[i].Enabled
				}
			}
		} else {
			id := strings.TrimPrefix(data, "adm:panelproduct:delete:")
			kept := products[:0]
			for _, product := range products {
				if product.ID != id {
					kept = append(kept, product)
				}
			}
			products = kept
		}
		payg.PanelProducts = products
		payg.PanelProductsSet = true
		if err := rt.ws.savePaygSettings(payg); err != nil {
			rt.admResult(chatID, lang, "⚠️ "+err.Error(), "adm:paneloffer")
			return true
		}
		rt.admShowPanelProducts(chatID, lang)
	case data == "adm:wallettoggle":
		rt.shop().WalletDisabled = !rt.shop().WalletDisabled
		if err := rt.saveState(); err != nil {
			rt.shop().WalletDisabled = !rt.shop().WalletDisabled
			rt.admSaveFailed(chatID, lang, "adm:shop")
			return true
		}
		rt.admShowShop(chatID, lang)
	case data == "adm:walletadj":
		if u == nil {
			rt.admShowShop(chatID, lang)
			return true
		}
		rt.admStartInput(chatID, lang, u, "wallet_adj_user", "",
			admText(lang, "👛 شارژ/کسر کیف پول کاربر", "👛 Adjust a wallet"),
			admText(lang, "نام کاربری کاربر را بفرستید (مثل @buyer).",
				"Send the buyer's username (e.g. @buyer)."),
			"adm:shop")
	default:
		return false
	}
	return true
}

// parseAmountOrZero is sbParseAmount plus an explicit zero
// (sbParseAmount itself only accepts positive amounts).
func parseAmountOrZero(body string) (int64, bool) {
	if t := sbNormalizeDigits(strings.TrimSpace(body)); t == "0" {
		return 0, true
	}
	return sbParseAmount(body)
}

// parseGBOrZero parses a GB figure (Persian digits and decimal
// separator included); zero means unlimited.
func parseGBOrZero(body string) (float64, bool) {
	t := sbNormalizeDigits(strings.TrimSpace(body))
	t = strings.ReplaceAll(t, "٫", ".")
	if t == "0" {
		return 0, true
	}
	v, err := strconv.ParseFloat(t, 64)
	if err != nil || !validTrafficGB(v) {
		return 0, false
	}
	return v, true
}

// admSavePanelProduct appends one product to the catalogue
// (materialising the legacy PAYG offer into the list first, so
// adding a product never silently drops the product already on
// sale) and reports the saved product.
func (rt *salesBotRuntime) admSavePanelProduct(chatID int64, lang string, product panelProduct) {
	payg := rt.ws.loadPaygSettings()
	payg.PanelProducts = append(panelProductsOf(payg), product)
	payg.PanelProductsSet = true
	if err := rt.ws.savePaygSettings(payg); err != nil {
		rt.admResult(chatID, lang, "⚠️ "+err.Error(), "adm:paneloffer")
		return
	}
	saved := rt.ws.loadPaygSettings()
	rt.admResult(chatID, lang, admText(lang,
		"✅ محصول پنل اضافه شد: "+panelProductLabel(lang, product, saved),
		"✅ Panel product added: "+panelProductLabel(lang, product, saved)), "adm:paneloffer")
}

// shopAdminInput handles typed steps of shop admin flows. retry
// re-prompts the same step (from handleAdminInput).
func (rt *salesBotRuntime) shopAdminInput(chatID int64, lang string, u *salesBotUser,
	kind, target, body string, retry func(title, guide string)) bool {
	next := func(newKind, newTarget, title, guide, back, accum string) {
		keepMsg := u.Session.AdminMsgID
		rt.admStartInput(chatID, lang, u, newKind, newTarget, title, guide, back)
		u.Session.AdminMsgID = keepMsg
		u.Session.AdminText = accum
		rt.saveState()
	}
	switch kind {
	case "gw_field":
		parts := strings.SplitN(target, "|", 2)
		if len(parts) != 2 {
			u.clearSession()
			rt.admShowShop(chatID, lang)
			return true
		}
		def, ok := salesGatewayDefByID(parts[0])
		if !ok {
			u.clearSession()
			rt.admShowShop(chatID, lang)
			return true
		}
		value := strings.TrimSpace(body)
		if value == "-" {
			value = ""
		}
		if parts[1] == "base_url" && value != "" {
			if err := validatePublicHTTPSBase(value); err != nil {
				retry("🌐 "+def.Label, admText(lang,
					"⚠️ آدرس پایه باید https عمومی با دامنه باشد (مثل https://pay.example.com).",
					"⚠️ The base URL must be a public https domain (e.g. https://pay.example.com)."))
				return true
			}
			value = strings.TrimRight(value, "/")
		}
		cfg := rt.shop().Gateways[parts[0]]
		created := cfg == nil
		if created {
			cfg = &salesGatewayConfig{}
			rt.shop().Gateways[parts[0]] = cfg
		}
		if cfg.Fields == nil {
			cfg.Fields = map[string]string{}
		}
		prevValue, hadValue := cfg.Fields[parts[1]]
		cfg.Fields[parts[1]] = value
		saveErr := rt.saveState()
		// The typed secret must not sit in the chat history,
		// saved or not.
		if rt.lastMsgID != 0 {
			rt.deleteMessage(chatID, rt.lastMsgID)
		}
		u.clearSession()
		if saveErr != nil {
			if created {
				delete(rt.shop().Gateways, parts[0])
			} else if hadValue {
				cfg.Fields[parts[1]] = prevValue
			} else {
				delete(cfg.Fields, parts[1])
			}
			rt.admSaveFailed(chatID, lang, "adm:gw:"+parts[0])
			return true
		}
		rt.admShowGateway(chatID, lang, parts[0])
	case "coupon_code":
		code := normalizeCouponCode(body)
		if !couponCodeOK(code) {
			retry(admText(lang, "🎟 ساخت کد", "🎟 New code"), admText(lang,
				"⚠️ کد باید ۳ تا ۳۲ نویسهٔ حروف انگلیسی/عدد/خط تیره باشد.",
				"⚠️ The code must be 3–32 letters/digits/dashes."))
			return true
		}
		if _, exists := rt.state.Coupons[code]; exists {
			retry(admText(lang, "🎟 ساخت کد", "🎟 New code"), admText(lang,
				"⚠️ این کد قبلاً ساخته شده است.", "⚠️ This code already exists."))
			return true
		}
		guide := admText(lang, "مرحلهٔ ۲ از ۴ — مبلغ را به تومان بفرستید.",
			"Step 2 of 4 — send the amount in Toman.")
		if target == "percent" {
			guide = admText(lang, "مرحلهٔ ۲ از ۴ — درصد تخفیف را بفرستید (۱ تا ۱۰۰).",
				"Step 2 of 4 — send the discount percent (1–100).")
		}
		next("coupon_value", target, admText(lang, "🎟 ساخت کد "+code, "🎟 New code "+code),
			guide, "adm:coupons", code)
	case "coupon_value":
		value, ok := sbParseAmount(body)
		if !ok || value <= 0 || (target == "percent" && value > 100) ||
			(target != "percent" && value > paygMaxAmountToman) {
			retry(admText(lang, "🎟 ساخت کد", "🎟 New code"), admText(lang,
				"⚠️ مقدار معتبر نیست؛ فقط عدد بفرستید.", "⚠️ Invalid value; send a number only."))
			return true
		}
		next("coupon_maxuses", target, admText(lang, "🎟 ساخت کد", "🎟 New code"),
			admText(lang, "مرحلهٔ ۳ از ۴ — حداکثر تعداد استفاده را بفرستید (۰ یعنی نامحدود).",
				"Step 3 of 4 — send the max total uses (0 = unlimited)."),
			"adm:coupons", u.Session.AdminText+"|"+strconv.FormatInt(value, 10))
	case "coupon_maxuses":
		maxUses, ok := parseAmountOrZero(body)
		if !ok || maxUses < 0 || maxUses > 1000000 {
			retry(admText(lang, "🎟 ساخت کد", "🎟 New code"), admText(lang,
				"⚠️ عدد معتبر بفرستید.", "⚠️ Send a valid number."))
			return true
		}
		next("coupon_expiry", target, admText(lang, "🎟 ساخت کد", "🎟 New code"),
			admText(lang, "مرحلهٔ ۴ از ۴ — اعتبار کد چند روز باشد؟ (۰ یعنی بدون انقضا)",
				"Step 4 of 4 — valid for how many days? (0 = no expiry)"),
			"adm:coupons", u.Session.AdminText+"|"+strconv.FormatInt(maxUses, 10))
	case "coupon_expiry":
		days, ok := parseAmountOrZero(body)
		if !ok || days < 0 || days > 3650 {
			retry(admText(lang, "🎟 ساخت کد", "🎟 New code"), admText(lang,
				"⚠️ عدد معتبر بفرستید.", "⚠️ Send a valid number."))
			return true
		}
		parts := strings.Split(u.Session.AdminText, "|")
		if len(parts) != 3 {
			u.clearSession()
			rt.admShowCoupons(chatID, lang)
			return true
		}
		value, _ := strconv.ParseInt(parts[1], 10, 64)
		maxUses, _ := strconv.ParseInt(parts[2], 10, 64)
		coupon := &salesCoupon{
			Code: parts[0], Kind: target, Value: value,
			MaxUses: int(maxUses), PerUserLimit: 1,
			Enabled: true, CreatedAt: rt.now,
		}
		if err := normalizeCouponForSave(coupon); err != nil {
			u.clearSession()
			rt.admResult(chatID, lang, "⚠️ "+err.Error(), "adm:coupons")
			return true
		}
		if days > 0 {
			coupon.ExpiresAt = rt.now + days*86400
		}
		rt.state.Coupons[coupon.Code] = coupon
		// Round 81: a failed save must not read as success --
		// the code would show in this session and vanish on
		// restart.
		if err := rt.saveState(); err != nil {
			delete(rt.state.Coupons, coupon.Code)
			u.clearSession()
			rt.presentHTML(chatID, admText(lang,
				"⚠️ ذخیرهٔ کد انجام نشد؛ کد ساخته نشد. دوباره تلاش کنید.",
				"⚠️ The code could not be saved; it was not created. Please try again."),
				inlineKeyboard(sbMainRow(lang)))
			return true
		}
		u.clearSession()
		rt.admShowCoupons(chatID, lang)
	case "panel_offer_days":
		mode := target
		days, ok := parseAmountOrZero(body)
		if rt.ws.salesScope != "" || !ok || days < 0 || days > maxPanelDurationDays ||
			(mode != "payg" && mode != "manual") ||
			(mode == "manual" && days <= 0) {
			retry(admText(lang, "🖥 افزودن محصول پنل", "🖥 Add panel product"),
				admText(lang, fmt.Sprintf("⚠️ عددی بین ۰ تا %d بفرستید (۰ یعنی بدون محدودیت زمان؛ برای دستی بیشتر از صفر).", maxPanelDurationDays),
					fmt.Sprintf("⚠️ Send a number between 0 and %d (0 = no fixed duration; Manual needs more than zero).", maxPanelDurationDays)))
			return true
		}
		stepFA, stepEN := "مرحلهٔ ۲ از ۲", "Step 2 of 2"
		if mode == "manual" {
			stepFA, stepEN = "مرحلهٔ ۲ از ۴", "Step 2 of 4"
		}
		next("panel_offer_users", mode, admText(lang, "🖥 افزودن محصول پنل: "+panelModeLabel(lang, mode),
			"🖥 Add panel product: "+panelModeLabel(lang, mode)),
			admText(lang, stepFA+" — حداکثر تعداد کاربر پنل را بفرستید (۰ یعنی نامحدود).",
				stepEN+" — send the panel user cap (0 = unlimited)."),
			"adm:paneloffer", strconv.FormatInt(days, 10))
	case "panel_offer_users":
		mode := target
		users, ok := parseAmountOrZero(body)
		days, derr := strconv.ParseInt(u.Session.AdminText, 10, 64)
		if rt.ws.salesScope != "" || !ok || derr != nil || users < 0 || users > maxPanelMaxUsers ||
			(mode != "payg" && mode != "manual") {
			retry(admText(lang, "🖥 افزودن محصول پنل", "🖥 Add panel product"),
				admText(lang, fmt.Sprintf("⚠️ عددی بین ۰ تا %d بفرستید (۰ یعنی نامحدود).", maxPanelMaxUsers),
					fmt.Sprintf("⚠️ Send a number between 0 and %d (0 = unlimited).", maxPanelMaxUsers)))
			return true
		}
		if mode == "manual" {
			next("panel_offer_traffic", mode, admText(lang, "🖥 افزودن محصول دستی", "🖥 Add Manual product"),
				admText(lang, "مرحلهٔ ۳ از ۴ — سقف حجم پنل را به گیگ بفرستید (۰ یعنی نامحدود).",
					"Step 3 of 4 — send the panel traffic cap in GB (0 = unlimited)."),
				"adm:paneloffer", u.Session.AdminText+"|"+strconv.FormatInt(users, 10))
			return true
		}
		product := panelProduct{BillingMode: mode, Enabled: true,
			DurationDays: int(days), MaxUsers: int(users)}
		u.clearSession()
		rt.admSavePanelProduct(chatID, lang, product)
	case "panel_offer_traffic":
		gb, ok := parseGBOrZero(body)
		parts := strings.Split(u.Session.AdminText, "|")
		if rt.ws.salesScope != "" || target != "manual" || !ok || len(parts) != 2 {
			retry(admText(lang, "🖥 افزودن محصول دستی", "🖥 Add Manual product"),
				admText(lang, "⚠️ سقف حجم را به گیگ بفرستید (۰ یعنی نامحدود).",
					"⚠️ Send the traffic cap in GB (0 = unlimited)."))
			return true
		}
		next("panel_offer_price", "manual", admText(lang, "🖥 افزودن محصول دستی", "🖥 Add Manual product"),
			admText(lang, "مرحلهٔ ۴ از ۴ — قیمت ثابت محصول دستی را به تومان بفرستید.",
				"Step 4 of 4 — send the Manual product fixed price in Toman."),
			"adm:paneloffer", u.Session.AdminText+"|"+strconv.FormatFloat(gb, 'f', -1, 64))
	case "panel_offer_price":
		price, ok := sbParseAmount(body)
		parts := strings.Split(u.Session.AdminText, "|")
		if rt.ws.salesScope != "" || target != "manual" || !ok || price <= 0 || len(parts) != 3 {
			retry(admText(lang, "🖥 افزودن محصول دستی", "🖥 Add Manual product"),
				admText(lang, "⚠️ قیمت ثابت را به تومان بفرستید (بیشتر از صفر).",
					"⚠️ Send the fixed price in Toman (more than zero)."))
			return true
		}
		days, _ := strconv.ParseInt(parts[0], 10, 64)
		users, _ := strconv.ParseInt(parts[1], 10, 64)
		gb, _ := strconv.ParseFloat(parts[2], 64)
		product := panelProduct{BillingMode: "manual", Enabled: true,
			DurationDays: int(days), MaxUsers: int(users),
			TrafficCapGB: gb, Price: price}
		u.clearSession()
		rt.admSavePanelProduct(chatID, lang, product)
	case "panel_offer_months":
		months, ok := parseAmountOrZero(body)
		if rt.ws.salesScope != "" || target != "manual-monthly" || !ok ||
			months <= 0 || months > maxPanelDurationMonths {
			retry(admText(lang, "🖥 افزودن محصول دستی ماهانه", "🖥 Add monthly Manual product"),
				admText(lang, fmt.Sprintf("⚠️ عددی بین ۱ تا %d ماه بفرستید.", maxPanelDurationMonths),
					fmt.Sprintf("⚠️ Send a number between 1 and %d months.", maxPanelDurationMonths)))
			return true
		}
		next("panel_offer_monthly_users", "manual-monthly",
			admText(lang, "🖥 افزودن محصول دستی ماهانه", "🖥 Add monthly Manual product"),
			admText(lang, "مرحلهٔ ۲ از ۴ — حداکثر تعداد کاربر پنل را بفرستید (بیشتر از صفر؛ قیمت ماهانه به‌ازای هر کاربر حساب می‌شود).",
				"Step 2 of 4 — send the panel user cap (more than zero; the monthly price is per user)."),
			"adm:paneloffer", strconv.FormatInt(months, 10))
	case "panel_offer_monthly_users":
		users, ok := parseAmountOrZero(body)
		months, merr := strconv.ParseInt(u.Session.AdminText, 10, 64)
		if rt.ws.salesScope != "" || target != "manual-monthly" || !ok || merr != nil ||
			months <= 0 || months > maxPanelDurationMonths ||
			users <= 0 || users > maxPanelMaxUsers {
			retry(admText(lang, "🖥 افزودن محصول دستی ماهانه", "🖥 Add monthly Manual product"),
				admText(lang, fmt.Sprintf("⚠️ عددی بین ۱ تا %d بفرستید.", maxPanelMaxUsers),
					fmt.Sprintf("⚠️ Send a number between 1 and %d.", maxPanelMaxUsers)))
			return true
		}
		next("panel_offer_monthly_traffic", "manual-monthly",
			admText(lang, "🖥 افزودن محصول دستی ماهانه", "🖥 Add monthly Manual product"),
			admText(lang, "مرحلهٔ ۳ از ۴ — سقف حجم پنل را به گیگ بفرستید (۰ یعنی نامحدود).",
				"Step 3 of 4 — send the panel traffic cap in GB (0 = unlimited)."),
			"adm:paneloffer", u.Session.AdminText+"|"+strconv.FormatInt(users, 10))
	case "panel_offer_monthly_traffic":
		gb, ok := parseGBOrZero(body)
		parts := strings.Split(u.Session.AdminText, "|")
		if rt.ws.salesScope != "" || target != "manual-monthly" || !ok || len(parts) != 2 {
			retry(admText(lang, "🖥 افزودن محصول دستی ماهانه", "🖥 Add monthly Manual product"),
				admText(lang, "⚠️ سقف حجم را به گیگ بفرستید (۰ یعنی نامحدود).",
					"⚠️ Send the traffic cap in GB (0 = unlimited)."))
			return true
		}
		next("panel_offer_monthly_rate", "manual-monthly",
			admText(lang, "🖥 افزودن محصول دستی ماهانه", "🖥 Add monthly Manual product"),
			admText(lang, "مرحلهٔ ۴ از ۴ — قیمت هر کاربر در ماه را به تومان بفرستید.",
				"Step 4 of 4 — send the price per user per month in Toman."),
			"adm:paneloffer", u.Session.AdminText+"|"+strconv.FormatFloat(gb, 'f', -1, 64))
	case "panel_offer_monthly_rate":
		rate, ok := sbParseAmount(body)
		parts := strings.Split(u.Session.AdminText, "|")
		if rt.ws.salesScope != "" || target != "manual-monthly" || !ok || rate <= 0 || len(parts) != 3 {
			retry(admText(lang, "🖥 افزودن محصول دستی ماهانه", "🖥 Add monthly Manual product"),
				admText(lang, "⚠️ قیمت هر کاربر در ماه را به تومان بفرستید (بیشتر از صفر).",
					"⚠️ Send the price per user per month in Toman (more than zero)."))
			return true
		}
		months, _ := strconv.ParseInt(parts[0], 10, 64)
		users, _ := strconv.ParseInt(parts[1], 10, 64)
		gb, _ := strconv.ParseFloat(parts[2], 64)
		// Price stays 0 here: validatePanelProducts derives and
		// stores rate*users*months on save (and refuses an
		// over-cap total), exactly like the web/API surfaces.
		product := panelProduct{BillingMode: "manual", Enabled: true,
			DurationMonths: int(months), MaxUsers: int(users),
			TrafficCapGB: gb, PricePerUserMonth: rate}
		u.clearSession()
		rt.admSavePanelProduct(chatID, lang, product)
	case "commission":
		percent, ok := parseAmountOrZero(body)
		if !ok || percent < 0 || percent > 100 {
			retry(admText(lang, "👥 درصد پورسانت", "👥 Commission %"), admText(lang,
				"⚠️ عددی بین ۰ تا ۱۰۰ بفرستید.", "⚠️ Send a number between 0 and 100."))
			return true
		}
		prevPercent := rt.shop().ReferralPercent
		rt.shop().ReferralPercent = int(percent)
		if err := rt.saveState(); err != nil {
			rt.shop().ReferralPercent = prevPercent
			u.clearSession()
			rt.admSaveFailed(chatID, lang, "adm:shop")
			return true
		}
		u.clearSession()
		rt.admShowShop(chatID, lang)
	case "wallet_adj_user":
		name := strings.TrimPrefix(strings.TrimSpace(body), "@")
		var found *salesBotUser
		for _, other := range rt.state.Users {
			if other.Username != "" && strings.EqualFold(other.Username, name) {
				found = other
				break
			}
		}
		if found == nil {
			retry(admText(lang, "👛 شارژ/کسر کیف پول", "👛 Adjust a wallet"), admText(lang,
				"⚠️ کاربری با این نام کاربری پیدا نشد؛ کاربر باید حداقل یک بار ربات را استارت کرده باشد.",
				"⚠️ No user with that username; they must have started the bot at least once."))
			return true
		}
		next("wallet_adj_amount", strconv.FormatInt(found.ID, 10),
			admText(lang, "👛 کیف پول @"+found.Username, "👛 Wallet of @"+found.Username),
			admText(lang, fmt.Sprintf("موجودی فعلی: %s\nمبلغ را بفرستید؛ مثبت یعنی شارژ، منفی یعنی کسر (مثل ۵۰۰۰۰ یا -۲۰۰۰۰).",
				sbFormatPrice(found.WalletBalance, lang)),
				fmt.Sprintf("Current balance: %s\nSend the amount; positive credits, negative debits (e.g. 50000 or -20000).",
					sbFormatPrice(found.WalletBalance, lang))),
			"adm:shop", "")
	case "wallet_adj_amount":
		userID, _ := strconv.ParseInt(target, 10, 64)
		negative := strings.HasPrefix(strings.TrimSpace(body), "-")
		amount, ok := sbParseAmount(body)
		if negative {
			amount = -amount
		}
		if !ok || amount == 0 {
			retry(admText(lang, "👛 شارژ/کسر کیف پول", "👛 Adjust a wallet"), admText(lang,
				"⚠️ مبلغ معتبر بفرستید.", "⚠️ Send a valid amount."))
			return true
		}
		// Snapshot for save-failure rollback (round 85): the
		// buyer must not be told their balance changed when
		// the movement never persisted.
		buyer := rt.walletUser(userID)
		prevBalance := buyer.WalletBalance
		prevTxns := append([]salesWalletTxn{}, rt.state.WalletTxns...)
		prevEvents := len(rt.pendingPublicEvents)
		balance, moved := rt.walletMove(userID, amount, "admin_adjust", "")
		u.clearSession()
		if !moved {
			rt.admResult(chatID, lang, admText(lang,
				"⚠️ موجودی کاربر برای این کسر کافی نیست؛ چیزی تغییر نکرد.",
				"⚠️ The buyer's balance does not cover that debit; nothing changed."), "adm:shop")
			return true
		}
		if err := rt.saveState(); err != nil {
			buyer.WalletBalance = prevBalance
			rt.state.WalletTxns = prevTxns
			rt.pendingPublicEvents = rt.pendingPublicEvents[:prevEvents]
			rt.admSaveFailed(chatID, lang, "adm:shop")
			return true
		}
		buyerLang := rt.langOf(userID)
		_ = rt.sendHTML(userID, fmt.Sprintf("%s\n\n%s: <b>%s</b>",
			shopText(buyerLang, "👛 موجودی کیف پول شما به‌روز شد.", "👛 Your wallet balance was updated."),
			shopText(buyerLang, "موجودی", "Balance"), sbFormatPrice(balance, buyerLang)),
			inlineKeyboard(sbMainRow(buyerLang)))
		rt.admResult(chatID, lang, admText(lang,
			fmt.Sprintf("✅ انجام شد. موجودی جدید: <b>%s</b>", sbFormatPrice(balance, lang)),
			fmt.Sprintf("✅ Done. New balance: <b>%s</b>", sbFormatPrice(balance, lang))), "adm:shop")
	case "ticket_reply":
		id, _ := strconv.ParseInt(target, 10, 64)
		t, exists := rt.state.Tickets[target]
		if !exists || strings.TrimSpace(body) == "" {
			u.clearSession()
			rt.admShowTickets(chatID, lang)
			return true
		}
		prevTicket := *t
		prevTicket.Messages = append([]salesTicketMsg{}, t.Messages...)
		if err := appendTicketMessage(t, "admin", sbTruncateRunes(strings.TrimSpace(body), 2000), rt.now); err != nil {
			u.clearSession()
			rt.admResult(chatID, lang, checkoutErrText(lang, "ticket_message_limit"), "adm:tickets")
			return true
		}
		t.Status = "answered"
		if err := rt.saveState(); err != nil {
			*t = prevTicket
			u.clearSession()
			rt.admSaveFailed(chatID, lang, "adm:tickets")
			return true
		}
		rt.ws.emitPublicEvent("ticket.replied", map[string]any{"id": t.ID, "telegram_user_id": t.TelegramUserID})
		u.clearSession()
		buyerLang := rt.langOf(t.TelegramUserID)
		rt.markEffect("ticket")
		_ = rt.sendHTML(t.TelegramUserID, fmt.Sprintf("%s\n\n%s",
			fmt.Sprintf(shopText(buyerLang, "🎫 <b>پاسخ تیکت #%d</b>", "🎫 <b>Reply to ticket #%d</b>"), id),
			sbEsc(sbTruncateRunes(strings.TrimSpace(body), 2000))),
			inlineKeyboard(
				[]map[string]any{kbButton(shopText(buyerLang, "🎫 مشاهده تیکت", "🎫 View ticket"),
					"ticket:view:"+target)},
				sbMainRow(buyerLang)))
		rt.admShowTicket(chatID, lang, id)
	default:
		return false
	}
	return true
}
