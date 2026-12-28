package web

import (
	"strconv"
	"strings"
)

// Two-section main menu (master bot): the DNS-subscription section
// is the default; the panel section is one tap away and switching
// edits the same message in place. A reseller bot only ever shows
// the subscription section — no panel section, no switch button,
// no master brand. The row layout is fixed by product decision;
// a stored legacy layout keeps its hidden items, button styles
// and custom buttons (order/columns are preserved in storage but
// no longer reshuffle the fixed rows), and unknown legacy keys
// are ignored instead of breaking the menu.

const (
	menuSectionDNS   = "dns"
	menuSectionPanel = "panel"
)

// menuSectionOf resolves the user's current section. The panel
// section exists only on the master bot while panel sales are on;
// everywhere else (reseller scope, sell_mode=dns) it collapses to
// the subscription section.
func (rt *salesBotRuntime) menuSectionOf(u *salesBotUser) string {
	if rt.ws.panelSellEnabled() && !rt.ws.dnsSellEnabled() {
		return menuSectionPanel // panel-only shop: panel is the default
	}
	if u != nil && u.MenuSection == menuSectionPanel && rt.ws.panelSellEnabled() {
		return menuSectionPanel
	}
	return menuSectionDNS
}

func (rt *salesBotRuntime) sectionText(lang, section string) string {
	if v := strings.TrimSpace(rt.shop().Texts["menu_"+section+"_text"]); v != "" {
		return sbEsc(v)
	}
	if section == menuSectionPanel {
		return shopText(lang,
			"🖥 <b>بخش خرید پنل نمایندگی</b>\n\n"+
				"پنل نمایندگی خودتان را بگیرید و فروش <b>DNS گیمینگ</b> را با برند و ربات خودتان شروع کنید؛ کاربر بسازید، اشتراک بفروشید و همه‌چیز را از یک پنل مدیریت کنید.\n\n"+
				"💎 <b>دو مدل پرداخت، هر کدام که به کارتان می‌آید:</b>\n"+
				"• <b>Pay as you go</b> — بدون هزینهٔ ثابت ماهانه؛ فقط به‌اندازهٔ مصرف و کاربر فعال از موجودی پنل کم می‌شود.\n"+
				"• <b>دستی</b> — مدت و سقف حجم و کاربر مشخص، با یک پرداخت ثابت؛ برای شروع سریع و قابل‌پیش‌بینی.\n\n"+
				"🧪 قبل از خرید، سرویس تست را بگیرید و پنل را با خیال راحت امتحان کنید.\n"+
				"از دکمه‌های زیر ادامه دهید 👇",
			"🖥 <b>Reseller panel section</b>\n\n"+
				"Get your own reseller panel and sell <b>gaming DNS</b> under your own brand and bot: create users, sell subscriptions and manage everything from one panel.\n\n"+
				"💎 <b>Two billing models, whichever fits you:</b>\n"+
				"• <b>Pay as you go</b> — no fixed monthly fee; only usage and active users are deducted from your panel balance.\n"+
				"• <b>Manual</b> — a fixed term with traffic and user caps for one fixed payment; predictable and quick to start.\n\n"+
				"🧪 Take the trial service first and try the panel with confidence.\n"+
				"Continue with the buttons below 👇")
	}
	return shopText(lang,
		"⚡ <b>خرید اشتراک DNS گیمینگ</b>\n\n"+
			"به فروشگاه ما خوش آمدید 👋\n"+
			"اشتراک DNS گیمینگ، اتصال شما را برای بازی آنلاین پایدار و کم‌تأخیر می‌کند؛ بدون تنظیمات پیچیده، روی کنسول، موبایل و کامپیوتر.\n\n"+
			"🎮 <b>چرا این اشتراک؟</b>\n"+
			"• راه‌اندازی ساده در چند دقیقه، با آموزش قدم‌به‌قدم\n"+
			"• تحویل آنی بعد از تأیید پرداخت، همین‌جا در ربات\n"+
			"• مدیریت اشتراک، تمدید و کیف پول از همین منو\n"+
			"• پشتیبانی پاسخ‌گو در تمام مسیر\n\n"+
			"🧪 هنوز مطمئن نیستید؟ اول سرویس تست را امتحان کنید.\n"+
			"از دکمه‌های زیر شروع کنید 👇",
		"⚡ <b>Gaming DNS subscriptions</b>\n\n"+
			"Welcome to our shop 👋\n"+
			"A gaming DNS subscription keeps your connection stable and low-latency for online play — no complicated setup, on console, mobile and PC.\n\n"+
			"🎮 <b>Why this subscription?</b>\n"+
			"• Simple setup in minutes, with step-by-step guides\n"+
			"• Instant delivery here in the bot once payment is confirmed\n"+
			"• Manage your subscription, renewal and wallet from this menu\n"+
			"• Responsive support all the way\n\n"+
			"🧪 Not sure yet? Try the trial service first.\n"+
			"Start with the buttons below 👇")
}

// sectionKeyboard builds the fixed two-section rows. Feature
// switches and a stored layout's hidden list still apply per item;
// a row whose items are all off disappears instead of leaving a
// gap. Extras that are not part of the fixed layout (mini-app,
// trust/donate, custom buttons, language, admin) follow after it,
// each on its own uncrowded row.
func (rt *salesBotRuntime) sectionKeyboard(lang string, userID int64, section string) map[string]any {
	hidden := map[string]bool{}
	for _, h := range rt.shop().MenuLayout.Hidden {
		hidden[h] = true
	}
	// item returns the button for a layout key with the section's
	// exact label/callback, or nil when the item is off/hidden.
	item := func(key, label, data string) map[string]any {
		if hidden[key] {
			return nil
		}
		btn := kbButton(label, data)
		style := rt.shop().ButtonStyles[key]
		if style == "" {
			style = rt.shop().ButtonStyle
		}
		switch style {
		case "primary", "success", "danger":
			btn["style"] = style
		}
		return btn
	}
	rows := [][]map[string]any{}
	add := func(btns ...map[string]any) {
		var row []map[string]any
		for _, b := range btns {
			if b != nil {
				row = append(row, b)
			}
		}
		if len(row) > 0 {
			rows = append(rows, row)
		}
	}
	fa := lang == "fa"
	lbl := func(faText, enText string) string {
		if fa {
			return faText
		}
		return enText
	}
	wallet := func() map[string]any {
		if !rt.featureOn("wallet") {
			return nil
		}
		return item("wallet", lbl("کیف پول", "Wallet"), "menu:wallet")
	}
	support := func() map[string]any {
		if !rt.featureOn("support") {
			return nil
		}
		return item("support", lbl("پشتیبانی", "Support"), "menu:support")
	}
	referral := func() map[string]any {
		if !rt.featureOn("referral") {
			return nil
		}
		return item("referral", lbl("زیرمجموعه‌گیری", "Referral"), "menu:referral")
	}
	education := func(sec string) map[string]any {
		return item("education", lbl("آموزش استفاده", "How to use"), "menu:education:"+sec)
	}
	faq := func(sec string) map[string]any {
		return item("faq", lbl("سوالات متداول", "FAQ"), "menu:faq:"+sec)
	}

	if section == menuSectionPanel {
		if rt.ws.panelSellEnabled() {
			add(item("panel", lbl("⚡ خرید پنل", "⚡ Buy panel"), "menu:panel"))
		}
		add(item("mypanels", lbl("پنل‌های من", "My panels"), "menu:mypanels"), wallet())
		var trial map[string]any
		if rt.ws.panelSellEnabled() {
			trial = item("trial", lbl("سرویس تست", "Trial service"), "menu:paneltrial")
		}
		add(support(), trial)
		if rt.ws.dnsSellEnabled() {
			add(item("section_dns", lbl("بخش خرید اشتراک DNS", "DNS subscription section"), "menu:section:dns"))
		}
		add(education(menuSectionPanel), faq(menuSectionPanel))
		add(referral())
	} else {
		if rt.ws.dnsSellEnabled() {
			add(item("buy", lbl("⚡ خرید اشتراک DNS", "⚡ Buy DNS subscription"), "menu:buy"))
			add(item("mysubs", lbl("اشتراک‌های من", "My subscriptions"), "menu:subs"), wallet())
		} else {
			add(wallet())
		}
		var trial map[string]any
		if rt.ws.dnsSellEnabled() && rt.cfg.TrialEnabled && rt.featureOn("trial") {
			trial = item("trial", lbl("سرویس تست", "Trial service"), "menu:trial")
		}
		add(support(), trial)
		if rt.ws.panelSellEnabled() {
			add(item("section_panel", lbl("بخش خرید پنل", "Panel section"), "menu:section:panel"))
		}
		add(education(menuSectionDNS), faq(menuSectionDNS))
		add(referral())
	}

	// Extras after the fixed layout.
	if b, ok := rt.menuItemButton("miniapp", lang, userID); ok && !hidden["miniapp"] {
		add(b)
	}
	var trust, donate map[string]any
	if b, ok := rt.menuItemButton("trust", lang, userID); ok && !hidden["trust"] {
		trust = b
	}
	if b, ok := rt.menuItemButton("donate", lang, userID); ok && !hidden["donate"] {
		donate = b
	}
	add(trust, donate)
	for i, cb := range rt.shop().CustomButtons {
		if !cb.Enabled {
			continue
		}
		if cb.URL != "" {
			add(kbURLButton(cb.Label, cb.URL))
		} else {
			add(kbButton(cb.Label, "custom:"+strconv.Itoa(i)))
		}
	}
	var language, admin map[string]any
	if b, ok := rt.menuItemButton("language", lang, userID); ok && !hidden["language"] {
		language = b
	}
	if b, ok := rt.menuItemButton("admin", lang, userID); ok {
		admin = b
	}
	add(language, admin)
	return inlineKeyboard(rows...)
}

// showSectionMenu renders one section of the main menu (editing
// the tapped message when there is one).
func (rt *salesBotRuntime) showSectionMenu(chatID int64, lang string, userID int64, section, intro string) {
	if section == menuSectionPanel && !rt.ws.panelSellEnabled() {
		section = menuSectionDNS
	}
	if u := rt.state.Users[strconv.FormatInt(userID, 10)]; u != nil {
		u.MenuSection = section
	}
	text := rt.brandLine()
	if intro != "" {
		text += intro + "\n\n"
	}
	// A custom operator welcome rides above the section text; the
	// built-in generic welcome does not (the section text is the
	// welcome now).
	welcome := rt.cfg.WelcomeEN
	if lang == "fa" {
		welcome = rt.cfg.WelcomeFA
	}
	if w := strings.TrimSpace(welcome); w != "" &&
		w != "سلام! خوش آمدید 👋\nبرای شروع، یکی از گزینه‌های زیر را انتخاب کنید." &&
		w != "Hello! Welcome 👋\nPick an option below to get started." {
		text += sbEsc(w) + "\n\n"
	}
	// Round 19: the operator's banner text/link (portal
	// bot_banner -> scoped shop Texts["banner"]) shows above the
	// section text; it used to be stored and never shown.
	if banner := strings.TrimSpace(rt.shop().Texts["banner"]); banner != "" {
		text += sbEsc(banner) + "\n\n"
	}
	text += rt.sectionText(lang, section)
	if rt.editMsgID == 0 {
		rt.sendBanner(chatID, "start")
	}
	rt.markEffect("main_menu")
	rt.presentHTML(chatID, text, rt.sectionKeyboard(lang, userID, section))
}

// --- per-section education / FAQ ----------------------------------------------

func (rt *salesBotRuntime) showSectionEducation(chatID int64, lang, section string) {
	rt.markEffect("education")
	if section == menuSectionPanel && rt.ws.panelSellEnabled() {
		body := shopText(lang,
			"📚 <b>آموزش استفاده از پنل نمایندگی</b>\n\n"+
				"۱) بعد از خرید، آدرس ورود و نام کاربری و رمز پنل همین‌جا در ربات برایتان ارسال می‌شود؛ رمز را همان لحظه ذخیره کنید.\n"+
				"۲) اول نود بزن: در حالت نود اختصاصی (own) تا وقتی سرور خودتان را از بخش نودهای پنل وصل نکنید، فروش اشتراک در ربات شما ممکن نیست و پولی از خریدار گرفته نمی‌شود.\n"+
				"۳) وارد پنل شوید و از بخش کاربران، برای مشتری‌هایتان کاربر بسازید؛ مدت، حجم و تعداد دستگاه هر کاربر را همان‌جا تعیین می‌کنید.\n"+
				"۴) لینک اشتراک و رمز ثبت آی‌پی هر کاربر را از داخل پنل بگیرید و برای مشتری بفرستید؛ مشتری با همان لینک آی‌پی‌اش را ثبت و DNS را روی دستگاهش تنظیم می‌کند.\n"+
				"۵) ربات فروش خودتان را از داخل پنل وصل کنید تا مشتری‌ها مستقیم از ربات شما بخرند و تحویل خودکار بگیرند.\n"+
				"۶) در مدل Pay as you go موجودی پنل را از همین ربات شارژ کنید؛ در مدل دستی، قبل از تمام‌شدن مدت یا حجم تمدید کنید تا سرویس مشتری‌ها قطع نشود.\n\n"+
				"اگر جایی گیر کردید، از بخش پشتیبانی همین ربات پیام بدهید.",
			"📚 <b>How to use your reseller panel</b>\n\n"+
				"1) After purchase, your panel login address, username and password are sent right here in the bot; save the password immediately.\n"+
				"2) Add a node first: in own-node mode, until you connect your own server from the panel Nodes section, your bot cannot sell subscriptions and no buyer money is taken.\n"+
				"3) Sign in to the panel and create users for your customers, setting each user's term, traffic and device count.\n"+
				"4) Copy each user's subscription link and IP-registration secret from the panel and send them to your customer; they register their IP and set the DNS on their device from that link.\n"+
				"5) Connect your own sales bot from inside the panel so customers buy from your bot and receive delivery automatically.\n"+
				"6) On Pay as you go, charge your panel balance from this bot; on the manual model, renew before the term or traffic runs out so your customers are not cut off.\n\n"+
				"If you get stuck, message support in this bot.")
		rt.presentHTML(chatID, body, inlineKeyboard(sbMainRow(lang)))
		return
	}
	step2FA := "۲) داخل لینک، رمز ثبت آی‌پی را وارد کنید و روی همان دستگاه و اینترنتی که می‌خواهید بازی کنید، دکمهٔ «ثبت آی‌پی» را بزنید.\n"
	step2EN := "2) Inside the link, enter your IP-registration secret and tap Register IP on the same device and connection you play on.\n"
	if rt.ws.ipRegisterNoPassword() {
		step2FA = "۲) داخل لینک، روی همان دستگاه و اینترنتی که می‌خواهید بازی کنید، دکمهٔ «ثبت آی‌پی» را بزنید.\n"
		step2EN = "2) Inside the link, tap Register IP on the same device and connection you play on.\n"
	}
	body := shopText(lang,
		"📚 <b>آموزش استفاده از اشتراک DNS</b>\n\n"+
			"۱) لینک اشتراک‌تان را باز کنید؛ روی کارت تحویل و در «اشتراک‌های من» هست.\n"+
			step2FA+
			"۳) آدرس(های) DNS نمایش‌داده‌شده در لینک را روی کنسول، موبایل یا کامپیوترتان تنظیم کنید؛ اگر Secondary نمایش داده نشده، اشتراک تک‌آدرس است و خانهٔ دوم در همهٔ دستگاه‌ها و شبکه‌ها خالی بماند (Primary تکرار نشود). راهنمای هر دستگاه داخل همان لینک آمده است.\n"+
			"۴) اگر اینترنت یا آی‌پی‌تان عوض شد، دوباره وارد لینک شوید و آی‌پی جدید را ثبت کنید؛ خودکار جای آی‌پی قدیمی می‌نشیند و حذف دستی لازم نیست.\n\n"+
			"اگر جایی گیر کردید، از بخش پشتیبانی همین ربات پیام بدهید.",
		"📚 <b>How to use your DNS subscription</b>\n\n"+
			"1) Open your subscription link; it is on the delivery card and under My subscriptions.\n"+
			step2EN+
			"3) Set the DNS address(es) shown in the link on your console, mobile or PC; if no Secondary is shown the subscription is single-address and the second field stays blank on every device and network (do not repeat the Primary). Per-device steps are inside the link.\n"+
			"4) If your connection or IP changes, open the link again and register the new IP; it replaces the old IP automatically and no manual delete is needed.\n\n"+
			"If you get stuck, message support in this bot.")
	if rt.ws.ownNodeMissing() {
		body = ownNodeWarningText(lang) + "\n\n" + body
	}
	rows := [][]map[string]any{}
	// Operator-written guides stay available under the DNS
	// education screen, after the built-in steps.
	for i, g := range rt.shop().Education {
		if g.Enabled {
			rows = append(rows, []map[string]any{kbButton("📖 "+g.Title, "edu:"+strconv.Itoa(i))})
		}
	}
	rows = append(rows, sbMainRow(lang))
	rt.presentHTML(chatID, body, inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) showSectionFAQ(chatID int64, lang, section string) {
	rt.markEffect("faq")
	if section == menuSectionPanel && rt.ws.panelSellEnabled() {
		body := shopText(lang,
			"❓ <b>سوالات متداول پنل نمایندگی</b>\n\n"+
				"<b>پنل نمایندگی دقیقاً چیست؟</b>\nیک پنل اختصاصی برای فروش DNS گیمینگ با برند خودتان: کاربر می‌سازید، اشتراک می‌فروشید و ربات فروش خودتان را به آن وصل می‌کنید.\n\n"+
				"<b>مدل Pay as you go چطور حساب می‌شود؟</b>\nهزینهٔ ثابت ماهانه ندارد؛ مصرف و کاربر فعال به‌صورت دقیقه‌ای از موجودی پنل کم می‌شود. موجودی تمام شود، پنل موقت متوقف می‌شود و با شارژ، خودکار برمی‌گردد؛ داده‌ای پاک نمی‌شود.\n\n"+
				"<b>مدل دستی یعنی چه؟</b>\nمدت، سقف حجم و سقف کاربر مشخص را با یک پرداخت ثابت می‌خرید. با تمام‌شدن مدت یا حجم، پنل تا تمدید متوقف می‌شود.\n\n"+
				"<b>قبل از خرید می‌توانم امتحان کنم؟</b>\nبله؛ از دکمهٔ «سرویس تست» در بخش خرید پنل، تست رایگان پنل را بگیرید.\n\n"+
				"<b>بعد از پرداخت چه چیزی تحویل می‌گیرم؟</b>\nآدرس ورود، نام کاربری و رمز پنل همین‌جا در ربات ارسال می‌شود.\n\n"+
				"<b>چرا رباتم اشتراک نمی‌فروشد؟</b>\nدر حالت نود اختصاصی (own) اول نود بزن: تا سرور خودتان از بخش نودهای پنل وصل نشود، فروش و تحویل پولی انجام نمی‌شود و پولی از خریدار گرفته نمی‌شود.\n\n"+
				"<b>رمز پنل را گم کردم؛ چه کنم؟</b>\nاز پشتیبانی همین ربات درخواست ریست رمز بدهید.",
			"❓ <b>Reseller panel FAQ</b>\n\n"+
				"<b>What exactly is the reseller panel?</b>\nYour own panel for selling gaming DNS under your brand: create users, sell subscriptions and connect your own sales bot.\n\n"+
				"<b>How does Pay as you go work?</b>\nNo fixed monthly fee; usage and active users are deducted per minute from your panel balance. At zero balance the panel pauses and returns automatically after charging; no data is deleted.\n\n"+
				"<b>What is the manual model?</b>\nA fixed term with traffic and user caps for one fixed payment. When the term or traffic runs out, the panel pauses until renewal.\n\n"+
				"<b>Can I try before buying?</b>\nYes — take the free panel trial from the Trial service button in the panel section.\n\n"+
				"<b>What do I receive after payment?</b>\nYour panel login address, username and password, sent right here in the bot.\n\n"+
				"<b>Why won't my bot sell subscriptions?</b>\nIn own-node mode, add a node first: until your own server is connected from the panel Nodes section, paid sales and delivery stay off and no buyer money is taken.\n\n"+
				"<b>I lost my panel password. Now what?</b>\nAsk this bot's support for a password reset.")
		rt.presentHTML(chatID, body, inlineKeyboard(sbMainRow(lang)))
		return
	}
	body := sbTr(lang, "faq_title") + "\n\n" + rt.sbTrNoPassword(lang, "faq_body")
	if faq := strings.TrimSpace(rt.shop().Texts["faq"]); faq != "" {
		body += "\n\n" + sbEsc(faq)
	}
	if rt.ws.ownNodeMissing() {
		body = ownNodeWarningText(lang) + "\n\n" + body
	}
	rt.presentHTML(chatID, body,
		inlineKeyboard(sbMainRow(lang)))
}

// showMyPanels is the panel section's «پنل‌های من»: the buyer's own
// panel when they have one, otherwise a plain empty state with the
// way to buy/trial — never the product list dressed as "mine".
func (rt *salesBotRuntime) showMyPanels(chatID int64, lang string, u *salesBotUser) {
	if !rt.ws.panelSellEnabled() {
		rt.showSectionMenu(chatID, lang, u.ID, menuSectionDNS, "")
		return
	}
	u.MenuSection = menuSectionPanel
	if rt.ws.resellerByTelegramID(u.ID) != nil {
		rt.markEffect("my_panels")
		rt.showPanel(chatID, lang, u)
		return
	}
	rt.markEffect("my_panels")
	rt.presentHTML(chatID, shopText(lang,
		"🖥 <b>پنل‌های من</b>\n\nهنوز پنلی ندارید.\nبا «خرید پنل» پنل نمایندگی خودتان را بگیرید، یا اول سرویس تست را امتحان کنید.",
		"🖥 <b>My panels</b>\n\nYou do not have a panel yet.\nGet your reseller panel with Buy panel, or try the trial service first."),
		inlineKeyboard(
			[]map[string]any{kbButton(shopText(lang, "⚡ خرید پنل", "⚡ Buy panel"), "menu:panel")},
			[]map[string]any{kbButton(shopText(lang, "سرویس تست", "Trial service"), "menu:paneltrial")},
			sbMainRow(lang),
		))
}

// showPanelTrial explains the panel trial before claiming it; the
// claim itself stays the existing panel:trial callback.
func (rt *salesBotRuntime) showPanelTrial(chatID int64, lang string, u *salesBotUser) {
	if !rt.ws.panelSellEnabled() {
		rt.showSectionMenu(chatID, lang, u.ID, menuSectionDNS, "")
		return
	}
	u.MenuSection = menuSectionPanel
	rt.markEffect("trial")
	body := shopText(lang,
		"🧪 <b>سرویس تست پنل نمایندگی</b>\n\n"+
			"پنل را قبل از خرید، رایگان امتحان کنید: "+panelOfferLabel(lang, rt.panelTrialDays(), rt.panelTrialCap())+".\n"+
			"با فعال‌سازی، آدرس ورود و نام کاربری و رمز پنل همین‌جا ارسال می‌شود و می‌توانید کاربر بسازید و همهٔ بخش‌های پنل را ببینید.\n\n"+
			"تست برای هر حساب یک بار فعال می‌شود.",
		"🧪 <b>Reseller panel trial</b>\n\n"+
			"Try the panel free before buying: "+panelOfferLabel(lang, rt.panelTrialDays(), rt.panelTrialCap())+".\n"+
			"On activation, your panel login address, username and password are sent right here and you can create users and explore the whole panel.\n\n"+
			"The trial can be claimed once per account.")
	rt.presentHTML(chatID, body, inlineKeyboard(
		[]map[string]any{kbButton(rt.panelTrialLabel(lang), "panel:trial")},
		sbMainRow(lang),
	))
}
