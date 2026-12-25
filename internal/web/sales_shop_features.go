package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Bot web-panel features (1.0.35): everything the host panel's bot
// web panel (Faoxima tree) configures, wired into this bot runtime.
// Config lives in salesShopConfig; defaults preserve old behaviour.

// --- feature switches -------------------------------------------------------

func (rt *salesBotRuntime) featureOn(key string) bool { return rt.shop().featureOn(key) }

// --- texts catalog ----------------------------------------------------------

// shopTextCatalog: page intro texts the operator can override from
// the web panel (Texts map). Empty = built-in default.
var shopTextDefaults = map[string][2]string{
	"pause_message":   {"⏸ فروش موقتاً متوقف است؛ کمی بعد دوباره سر بزنید.", "⏸ Sales are paused for now; please check back soon."},
	"buy_intro":       {"🛒 پلن مناسب را انتخاب کنید:", "🛒 Pick a plan:"},
	"renew_intro":     {"♻️ اشتراکی که می‌خواهید تمدید شود را انتخاب کنید:", "♻️ Pick the subscription to renew:"},
	"trial_intro":     {"🎁 تست رایگان اشتراک گیمینگ:", "🎁 Free gaming trial:"},
	"wallet_intro":    {"👛 کیف پول شما:", "👛 Your wallet:"},
	"mysubs_intro":    {"📦 اشتراک‌های شما:", "📦 Your subscriptions:"},
	"orders_intro":    {"🧾 سفارش‌های شما:", "🧾 Your orders:"},
	"tariff_intro":    {"💎 تعرفه‌ها:", "💎 Tariffs:"},
	"education_intro": {"📚 آموزش و راهنما:", "📚 Guides:"},
	"referral_intro":  {"👥 زیرمجموعه‌گیری:", "👥 Referral:"},
	"panel_intro":     {"🖥 پنل نمایندگی:", "🖥 Reseller panel:"},
	"trust_intro":     {"✅ کانال اعتماد:", "✅ Trust channel:"},
	"delivery_footer": {"", ""},
}

// introLine returns the operator's custom section intro, or "" when
// unset so the historical page title stands alone.
func (rt *salesBotRuntime) introLine(key string) string {
	if v := strings.TrimSpace(rt.shop().Texts[key]); v != "" {
		return sbEsc(v) + "\n\n"
	}
	return ""
}

func (rt *salesBotRuntime) catalogText(key, lang string) string {
	if v := strings.TrimSpace(rt.shop().Texts[key]); v != "" {
		return v
	}
	d := shopTextDefaults[key]
	if lang == "fa" {
		return d[0]
	}
	return d[1]
}

// --- pause / pending limit --------------------------------------------------

func (rt *salesBotRuntime) pendingLimit() int {
	if rt.shop().PendingLimit == nil {
		return 3
	}
	return *rt.shop().PendingLimit
}

// pendingOrderCount counts every not-yet-decided order of the buyer
// — card receipts awaiting review, provisioning, AND online orders
// awaiting payment (round 7: awaiting_payment used to be invisible
// to the limit, so online orders could pile up without bound while
// holding coupon uses and wallet shares).
func (rt *salesBotRuntime) pendingOrderCount(userID int64) int {
	n := 0
	for _, o := range rt.state.Orders {
		if o.TelegramUserID == userID &&
			(o.Status == "pending" || o.Status == "provisioning" || o.Status == "awaiting_payment") {
			n++
		}
	}
	return n
}

// checkPendingLimit is the one gate every order-creation path runs
// (bot card, wallet/online/split, top-up, panel, mini app via the
// shared create functions). Expired awaiting payments are swept
// first so a dead order never blocks a fresh purchase.
func (rt *salesBotRuntime) checkPendingLimit(userID int64) error {
	rt.expireAwaitingPayments()
	if limit := rt.pendingLimit(); limit > 0 && rt.pendingOrderCount(userID) >= limit {
		return &checkoutError{"duplicate"}
	}
	return nil
}

func (rt *salesBotRuntime) salesPaused(panel bool) bool {
	if panel {
		return rt.shop().PausePanel
	}
	return rt.shop().PauseDNS
}

func (rt *salesBotRuntime) showPaused(chatID int64, lang string) {
	rt.presentHTML(chatID, sbEsc(rt.catalogText("pause_message", lang)),
		inlineKeyboard(sbMainRow(lang)))
}

// --- join gate --------------------------------------------------------------

func joinChatRef(chat string) any {
	chat = strings.TrimSpace(chat)
	if id, err := strconv.ParseInt(chat, 10, 64); err == nil {
		return id
	}
	if !strings.HasPrefix(chat, "@") {
		chat = "@" + chat
	}
	return chat
}

// channelMemberCache short-caches positive membership answers so
// the join gate does not put a Telegram round trip under
// salesBotMu on every message (round 9). Negatives are not cached:
// a user who just joined must pass immediately.
var channelMemberCache = struct {
	sync.Mutex
	entries map[string]time.Time
}{entries: map[string]time.Time{}}

func (rt *salesBotRuntime) isChannelMember(chat string, userID int64) (bool, string) {
	key := rt.bot.Token + "|" + strings.TrimSpace(chat) + "|" + strconv.FormatInt(userID, 10)
	channelMemberCache.Lock()
	if until, ok := channelMemberCache.entries[key]; ok && time.Now().Before(until) {
		channelMemberCache.Unlock()
		return true, "member"
	}
	channelMemberCache.Unlock()
	var res struct {
		Status string `json:"status"`
	}
	err := rt.ws.telegramCall(rt.ctx, rt.bot.Token, "getChatMember",
		map[string]any{"chat_id": joinChatRef(chat), "user_id": userID}, &res)
	if err != nil {
		return false, err.Error()
	}
	switch res.Status {
	case "creator", "administrator", "member", "restricted":
		channelMemberCache.Lock()
		if len(channelMemberCache.entries) > 4096 {
			channelMemberCache.entries = map[string]time.Time{}
		}
		channelMemberCache.entries[key] = time.Now().Add(60 * time.Second)
		channelMemberCache.Unlock()
		return true, res.Status
	}
	return false, res.Status
}

// testJoinChannel verifies the bot itself can see the channel (it
// must be an admin there for membership checks to work).
func (rt *salesBotRuntime) testJoinChannel(ch salesJoinChannel) (bool, string) {
	var me struct {
		ID int64 `json:"id"`
	}
	if err := rt.ws.telegramCall(rt.ctx, rt.bot.Token, "getMe", map[string]any{}, &me); err != nil {
		return false, err.Error()
	}
	ok, detail := rt.isChannelMember(ch.Chat, me.ID)
	if !ok {
		return false, "bot is not a member/admin: " + detail
	}
	return true, detail
}

// joinGateOK returns false (and shows the join screen) when the buyer
// still has to join a required channel.
func (rt *salesBotRuntime) joinGateOK(chatID int64, lang string, userID int64) bool {
	channels := rt.shop().JoinChannels
	if len(channels) == 0 || rt.isAdmin(userID) {
		return true
	}
	var missing []salesJoinChannel
	for _, ch := range channels {
		if ok, _ := rt.isChannelMember(ch.Chat, userID); !ok {
			missing = append(missing, ch)
		}
	}
	if len(missing) == 0 {
		return true
	}
	rows := [][]map[string]any{}
	for _, ch := range missing {
		link := strings.TrimSpace(ch.Link)
		if link == "" {
			link = "https://t.me/" + strings.TrimPrefix(strings.TrimSpace(ch.Chat), "@")
		}
		title := ch.Title
		if title == "" {
			title = ch.Chat
		}
		rows = append(rows, []map[string]any{kbURLButton("📣 "+title, link)})
	}
	rows = append(rows, []map[string]any{
		kbButton(shopText(lang, "✅ عضو شدم", "✅ I joined"), "menu:buy"),
	}, sbMainRow(lang))
	rt.presentHTML(chatID, shopText(lang,
		"📣 برای خرید، اول عضو کانال‌های زیر شوید و بعد «عضو شدم» را بزنید:",
		"📣 To buy, first join the channels below, then tap “I joined”:"),
		inlineKeyboard(rows...))
	return false
}

// --- campaign / first-buy discount ------------------------------------------

// campaignPercent is the live campaign percentage (0 when off or
// past its end).
func (rt *salesBotRuntime) campaignPercent() int {
	shop := rt.shop()
	if shop.CampaignEnabled && shop.CampaignPercent > 0 &&
		(shop.CampaignEndsAt == 0 || rt.now < shop.CampaignEndsAt) {
		return shop.CampaignPercent
	}
	return 0
}

// isPlanPurchaseKind reports whether an order kind is a
// subscription purchase (the thing the first-buy discount is
// for). Wallet top-ups, panel buys/charges/trials and gateway
// probes are not: round 13 — an approved top-up used to burn the
// first-buy discount before the buyer ever bought a plan, the
// host panel only lets a purchase order consume it. Legacy plan
// orders carry kind "" or "buy".
func isPlanPurchaseKind(kind string) bool {
	switch kind {
	case "", "new", "renewal", "buy":
		return true
	}
	return false
}

// firstBuyPercentFor is the first-buy percentage still available to
// the buyer: 0 once a plan purchase was approved, and 0 while another
// pending/awaiting/provisioning order already holds the reserved
// first-buy slot (round 7 — several card-to-card pendings each used
// to carry the first-buy discount and all could be approved).
// excludeOrderID lets the slot holder itself re-quote.
func (rt *salesBotRuntime) firstBuyPercentFor(userID int64, excludeOrderID string) int {
	shop := rt.shop()
	if shop.FirstBuyPercent <= 0 || userID == 0 {
		return 0
	}
	for _, o := range rt.state.Orders {
		if o.TelegramUserID != userID || o.ID == excludeOrderID {
			continue
		}
		if o.Status == "approved" && isPlanPurchaseKind(o.Kind) {
			return 0
		}
		if o.FirstBuyReserved &&
			(o.Status == "pending" || o.Status == "awaiting_payment" || o.Status == "provisioning") {
			return 0
		}
	}
	return shop.FirstBuyPercent
}

// extraDiscountPercent is the campaign + first-buy percentage that
// applies on top of any coupon (coupon first, then this percent of
// the remainder — never double-counted past the list price).
func (rt *salesBotRuntime) extraDiscountPercent(userID int64) int {
	pct := rt.campaignPercent() + rt.firstBuyPercentFor(userID, "")
	if pct > 100 {
		pct = 100
	}
	return pct
}

// --- antispam + reactions + new-user notify ---------------------------------

var (
	antispamMu   sync.Mutex
	antispamHits = map[string][]int64{}
)

func (rt *salesBotRuntime) antispamBlocked(userID int64) bool {
	shop := rt.shop()
	if shop.AntispamMax <= 0 || shop.AntispamWin <= 0 || rt.isAdmin(userID) {
		return false
	}
	now := time.Now().Unix()
	antispamMu.Lock()
	defer antispamMu.Unlock()
	cut := now - int64(shop.AntispamWin)
	// Prune stale keys so the map cannot grow without bound.
	if len(antispamHits) > 512 {
		for k, ts := range antispamHits {
			alive := ts[:0]
			for _, t := range ts {
				if t > cut {
					alive = append(alive, t)
				}
			}
			if len(alive) == 0 {
				delete(antispamHits, k)
			} else {
				antispamHits[k] = alive
			}
		}
	}
	// Scope+user: the same Telegram user in the master bot and a
	// reseller bot has independent budgets.
	key := rt.ws.salesScope + "|" + strconv.FormatInt(userID, 10)
	var hits []int64
	for _, t := range antispamHits[key] {
		if t > cut {
			hits = append(hits, t)
		}
	}
	hits = append(hits, now)
	antispamHits[key] = hits
	return len(hits) > shop.AntispamMax
}

var allowedReactions = map[string]bool{
	"❤": true, "👍": true, "🔥": true, "🎉": true, "👏": true,
	"😍": true, "🤩": true, "🙏": true, "💯": true, "⚡": true,
}

func (rt *salesBotRuntime) react(chatID, messageID int64, section string) {
	emoji := strings.TrimSpace(rt.shop().Reactions[section])
	if emoji == "" || !allowedReactions[emoji] || messageID == 0 {
		return
	}
	_ = rt.telegramSend("setMessageReaction", map[string]any{
		"chat_id": chatID, "message_id": messageID,
		"reaction": []map[string]any{{"type": "emoji", "emoji": emoji}},
	})
}

func (rt *salesBotRuntime) notifyNewUser(u *salesBotUser) {
	if !rt.featureOn("new_user_notify") || rt.isAdmin(u.ID) {
		return
	}
	name := u.Username
	if name == "" {
		name = strconv.FormatInt(u.ID, 10)
	}
	for _, id := range rt.alertTargets() {
		_ = rt.send(id, "🆕 کاربر جدید ربات: "+name, nil)
	}
}

// --- broadcast audiences ----------------------------------------------------

func (rt *salesBotRuntime) broadcastAudience(audience string) []*salesBotUser {
	switch audience {
	case "buyers":
		seen := map[int64]bool{}
		var out []*salesBotUser
		for _, sub := range rt.state.Subscriptions {
			if seen[sub.TelegramUserID] {
				continue
			}
			seen[sub.TelegramUserID] = true
			if u := rt.state.Users[strconv.FormatInt(sub.TelegramUserID, 10)]; u != nil &&
				!rt.state.BlockedUsers[strconv.FormatInt(u.ID, 10)] {
				out = append(out, u)
			}
		}
		return out
	case "resellers":
		var out []*salesBotUser
		if rt.ws.db == nil {
			return out
		}
		resellers, err := rt.ws.db.ListResellers()
		if err != nil {
			return out
		}
		seen := map[int64]bool{}
		for _, r := range resellers {
			if !r.Enabled {
				continue
			}
			// Owner identity first, bot admin as fallback.
			raw := strings.TrimSpace(r.TelegramUserID)
			if raw == "" {
				raw = strings.TrimSpace(r.BotAdminTelegramID)
			}
			id, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || id == 0 || seen[id] || rt.isBlocked(id) {
				continue
			}
			seen[id] = true
			out = append(out, &salesBotUser{ID: id, Lang: "fa"})
		}
		return out
	default: // all
		return rt.admBroadcastRecipients()
	}
}

// broadcastAudienceIDs snapshots the deduplicated, unblocked
// recipient ids for an audience (round 14: scheduled broadcasts
// keep the un-queued tail as pending ids instead of dropping it).
func (rt *salesBotRuntime) broadcastAudienceIDs(audience string) []int64 {
	var users []*salesBotUser
	if audience == "" || audience == "all" {
		users = rt.admBroadcastRecipients()
	} else {
		users = rt.broadcastAudience(audience)
	}
	seen := map[int64]bool{}
	var out []int64
	for _, u := range users {
		if u == nil || u.ID == 0 || seen[u.ID] || rt.isBlocked(u.ID) {
			continue
		}
		seen[u.ID] = true
		out = append(out, u.ID)
	}
	return out
}

// enqueueBroadcastIDs queues as many ids as the queue cap allows
// and returns the ids that did NOT fit, in order.
func (rt *salesBotRuntime) enqueueBroadcastIDs(ids []int64, body string, forceFA bool) (queued int, pending []int64) {
	for _, id := range ids {
		template := rt.cfg.BroadcastEN
		if forceFA || rt.langOf(id) == "fa" {
			template = rt.cfg.BroadcastFA
		}
		text := sbTruncateRunes(sbApplyTemplate(template, body), 4096)
		if rt.enqueueBroadcast(id, text) {
			queued++
		} else {
			pending = append(pending, id)
		}
	}
	if queued > 0 && rt.ws != nil {
		rt.ws.registerBroadcastScope(rt.ws.salesScope)
	}
	return queued, pending
}

// doBroadcastAudience enqueues for the chosen audience and
// returns (queued, dropped); the worker delivers (round 6).
func (rt *salesBotRuntime) doBroadcastAudience(audience, body string) (int, int) {
	queued, pending := rt.enqueueBroadcastIDs(rt.broadcastAudienceIDs(audience), body, audience == "resellers")
	return queued, len(pending)
}

// --- daily report / scheduled broadcasts / card auto-approve ----------------

func (rt *salesBotRuntime) sendDailyReport(force bool) int {
	shop := rt.shop()
	if !force {
		if !shopBool(shop.DailyReport, true) {
			return 0
		}
		if rt.now-shop.LastDailyReportAt < 20*3600 {
			return 0
		}
	}
	since := rt.now - 86400
	var sales int
	var revenue int64
	for _, o := range rt.state.Orders {
		if o.Status == "approved" && o.CreatedAt >= since {
			sales++
			revenue += o.Price
		}
	}
	pending := 0
	for _, o := range rt.state.Orders {
		if o.Status == "pending" || o.Status == "awaiting_payment" {
			pending++
		}
	}
	text := fmt.Sprintf("📊 گزارش روزانه فروش\nفروش ۲۴ ساعت اخیر: %d سفارش · %s تومان\nدر انتظار بررسی: %d\nکاربران ربات: %d",
		sales, sbFormatPrice(revenue, "fa"), pending, len(rt.state.Users))
	sent := 0
	for _, id := range rt.alertTargets() {
		if rt.send(id, text, nil) == nil {
			sent++
		}
	}
	if shop.ReportChat != "" {
		payload := map[string]any{"chat_id": joinChatRef(shop.ReportChat), "text": text}
		if topic := shop.ReportTopics["buy"]; topic != 0 {
			payload["message_thread_id"] = topic
		}
		if rt.telegramSend("sendMessage", payload) == nil {
			sent++
		}
	}
	if sent > 0 {
		shop.LastDailyReportAt = rt.now
		rt.saveState()
	}
	return sent
}

// runDueShopJobs: scheduled broadcasts, daily report, card
// auto-approve. Called from the sales scheduler pass.
func (rt *salesBotRuntime) runDueShopJobs() {
	// Expired online payments first: their coupon uses, wallet
	// shares and first-buy slots are released before anything
	// else reads order state.
	rt.expireAwaitingPayments()
	shop := rt.shop()
	changed := false
	for i := range shop.Scheduled {
		item := &shop.Scheduled[i]
		if item.SentAt == 0 && item.SendAt <= rt.now {
			// Round 14: snapshot the audience once, queue what
			// fits, keep the tail pending. The old code discarded
			// the dropped count and stamped SentAt after a partial
			// queue, losing the rest forever.
			ids := item.PendingIDs
			if ids == nil {
				ids = rt.broadcastAudienceIDs(item.Audience)
			}
			queued, pending := rt.enqueueBroadcastIDs(ids, item.Text, item.Audience == "resellers")
			item.SentCount += queued
			item.PendingIDs = pending
			item.DroppedCount = len(pending)
			if len(pending) == 0 && len(ids) > 0 {
				item.SentAt = rt.now
			} else if len(ids) == 0 {
				// Nobody to send to yet: retry later, never
				// stamp a zero-delivery broadcast as sent.
				item.SendAt = rt.now + 3600
			} else {
				// Queue cap hit: retry the tail shortly, after
				// the worker drains some of the queue.
				item.SendAt = rt.now + 300
			}
			changed = true
		}
	}
	if shop.CardReviewMode == "auto" && shop.CardAutoMinutes > 0 {
		for _, o := range rt.state.Orders {
			receiptAt := o.UpdatedAt
			if receiptAt == 0 {
				receiptAt = o.CreatedAt
			}
			if o.Status == "pending" && (o.PayMethod == "card" || o.PayMethod == "wallet_card") &&
				rt.now-receiptAt >= int64(shop.CardAutoMinutes)*60 {
				rt.panelAdmin = true
				cb := &tgCallback{ID: "auto", From: &tgUser{ID: rt.managerChatID()}}
				rt.decideOrder(rt.managerChatID(), cb, "order:approve:"+o.ID)
				rt.panelAdmin = false
			}
		}
	}
	// Panel-cap low-water alert.
	if shop.CapAlertRemaining > 0 && rt.ws.db != nil {
		if resellers, err := rt.ws.db.ListResellers(); err == nil {
			cap := rt.ws.loadPaygSettings().PanelSalesCap
			if cap > 0 && cap-len(resellers) <= shop.CapAlertRemaining &&
				rt.now-shop.LastCapAlertAt > 24*3600 {
				shop.LastCapAlertAt = rt.now
				changed = true
				for _, id := range rt.alertTargets() {
					_ = rt.send(id, fmt.Sprintf("⚠️ ظرفیت فروش پنل رو به اتمام است: %d جای خالی از %d.", cap-len(resellers), cap), nil)
				}
			}
		}
	}
	rt.sendDailyReport(false)
	if changed {
		rt.saveState()
	}
}

// --- trust channel ----------------------------------------------------------

func (rt *salesBotRuntime) postTrustPurchase(order *salesBotOrder) {
	shop := rt.shop()
	if !shop.TrustEnabled || shop.TrustChat == "" || !shopBool(shop.TrustPostPurchases, true) {
		return
	}
	// Anonymous: no buyer identity, ever.
	text := fmt.Sprintf("✅ یک خرید موفق ثبت شد\nپلن: %s · %d روز\nمبلغ: %s تومان",
		sbProfileLabel(order.Profile, "fa"), order.Days, sbFormatPrice(order.Price, "fa"))
	if order.Kind == "panel" || order.Kind == "panel_wallet" {
		text = fmt.Sprintf("✅ یک پنل نمایندگی فعال/شارژ شد\nمبلغ: %s تومان", sbFormatPrice(order.Price, "fa"))
	}
	_ = rt.telegramSend("sendMessage",
		map[string]any{"chat_id": joinChatRef(shop.TrustChat), "text": text})
}

// reportToGroup sends an order/ticket/error notice to the report
// group topic when configured.
func (rt *salesBotRuntime) reportToGroup(topic, text string) {
	shop := rt.shop()
	if shop.ReportChat == "" {
		return
	}
	payload := map[string]any{"chat_id": joinChatRef(shop.ReportChat), "text": text}
	if id := shop.ReportTopics[topic]; id != 0 {
		payload["message_thread_id"] = id
	}
	_ = rt.telegramSend("sendMessage", payload)
}

// --- banners (data URL -> real photo) ---------------------------------------

func (rt *salesBotRuntime) sendBanner(chatID int64, section string) {
	shop := rt.shop()
	data := shop.SectionBanners[section]
	if data == "" && section == "start" {
		data = shop.BannerData
	}
	if data == "" {
		return
	}
	raw, err := decodeDataURLImage(data)
	if err != nil {
		return
	}
	// Outside salesBotMu (round 7): the upload used to run inline
	// under the lock with http.DefaultClient (no timeout), so one
	// hung Telegram connection stalled every bot update behind a
	// decorative banner. Captured values only; bounded in flight.
	ws, token := rt.ws, rt.bot.Token
	select {
	case bannerSendSem <- struct{}{}:
		go func() {
			defer func() { <-bannerSendSem }()
			_ = ws.sendPhotoBytes(context.Background(), token, chatID, raw)
		}()
	default:
	}
}

// bannerSendSem bounds concurrent banner uploads.
var bannerSendSem = make(chan struct{}, 8)

func decodeDataURLImage(data string) ([]byte, error) {
	i := strings.Index(data, ",")
	if i < 0 || !strings.HasPrefix(data, "data:image/") {
		return nil, fmt.Errorf("not an image data URL")
	}
	raw, err := base64.StdEncoding.DecodeString(data[i+1:])
	if err != nil {
		return nil, err
	}
	if len(raw) > 700_000 {
		return nil, fmt.Errorf("image too large")
	}
	return raw, nil
}

// sendPhotoBytes uploads one photo with a hard client+context
// timeout (round 7: DefaultClient had none).
func (ws *WebServer) sendPhotoBytes(ctx context.Context, token string, chatID int64, raw []byte) error {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	_ = mw.WriteField("chat_id", strconv.FormatInt(chatID, 10))
	fw, err := mw.CreateFormFile("photo", "banner.jpg")
	if err != nil {
		return err
	}
	if _, err := fw.Write(raw); err != nil {
		return err
	}
	_ = mw.Close()
	url := "https://api.telegram.org/bot" + token + "/sendPhoto"
	if ws.telegramAPIBase != "" {
		url = strings.TrimSuffix(ws.telegramAPIBase, "/") + "/bot" + token + "/sendPhoto"
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	client := ws.telegramHTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var out struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	if !out.OK {
		return fmt.Errorf("telegram sendPhoto: %s", out.Description)
	}
	return nil
}

// --- education / custom buttons ---------------------------------------------

func (rt *salesBotRuntime) showEducation(chatID int64, lang string) {
	lines := []string{"📚 <b>" + sbEsc(rt.catalogText("education_intro", lang)) + "</b>", ""}
	rows := [][]map[string]any{}
	for i, g := range rt.shop().Education {
		if !g.Enabled {
			continue
		}
		rows = append(rows, []map[string]any{
			kbButton("📖 "+g.Title, "edu:"+strconv.Itoa(i)),
		})
	}
	if len(rows) == 0 {
		lines = append(lines, shopText(lang, "هنوز آموزشی ثبت نشده است.", "No guides yet."))
	}
	rows = append(rows, sbMainRow(lang))
	rt.presentHTML(chatID, strings.Join(lines, "\n"), inlineKeyboard(rows...))
}

func (rt *salesBotRuntime) showEducationItem(chatID int64, lang string, idx int) {
	guides := rt.shop().Education
	if idx < 0 || idx >= len(guides) || !guides[idx].Enabled {
		rt.showEducation(chatID, lang)
		return
	}
	g := guides[idx]
	rt.presentHTML(chatID, "📖 <b>"+sbEsc(g.Title)+"</b>\n\n"+sbEsc(g.Body),
		inlineKeyboard([]map[string]any{
			kbButton(sbTr(lang, "back"), "menu:education"),
		}, sbMainRow(lang)))
}

// afterOrderApproved: card cashback, trust-channel post and the
// report-group copy. Runs once per approval (settle is idempotent
// via the approved status check in settlePaidOrder).
func (rt *salesBotRuntime) afterOrderApproved(order *salesBotOrder) {
	if order.ApprovedHooksDone {
		return // cashback/trust/report exactly once per order
	}
	order.ApprovedHooksDone = true
	// Round 14: queued until the approval state commits.
	rt.queuePublicEvent("order.paid", orderView(order))
	shop := rt.shop()
	// Cashback is on the external (card-paid) share only, never on
	// the wallet share, and never on a wallet/panel charge itself.
	if shop.CardCashbackPercent > 0 && (order.PayMethod == "card" || order.PayMethod == "wallet_card") &&
		order.Kind != "topup" && order.Kind != "panel_wallet" {
		if external := orderExternalDue(order); external > 0 {
			back := external * int64(shop.CardCashbackPercent) / 100
			if back > 0 {
				rt.walletMove(order.TelegramUserID, back, "cashback", order.ID)
			}
		}
	}
	rt.postTrustPurchase(order)
	if shop.MiscReceiptToTopic {
		rt.reportToGroup("buy", fmt.Sprintf("🧾 سفارش تأیید شد: %s · %s تومان · روش: %s",
			sbOrderCode(order.ID), sbFormatPrice(order.Price, "fa"), order.PayMethod))
	}
}

// reminderDays from the web panel; empty = the historical 7/3/1.
func (rt *salesBotRuntime) reminderDays() []int64 {
	if len(rt.shop().ReminderDays) == 0 {
		return salesBotReminderDays
	}
	out := []int64{}
	for _, d := range rt.shop().ReminderDays {
		if d > 0 && d <= 60 {
			out = append(out, int64(d))
		}
	}
	if len(out) == 0 {
		return salesBotReminderDays
	}
	return out
}

// noteError keeps the last 20 shop errors for the bot admin screen
// (MiscShowErrors). Caller saves state.
func (rt *salesBotRuntime) noteError(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	rt.state.RecentErrors = append([]string{msg}, rt.state.RecentErrors...)
	if len(rt.state.RecentErrors) > 20 {
		rt.state.RecentErrors = rt.state.RecentErrors[:20]
	}
}
