package web

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Regression tests: two-section master bot menu, full Telegram
// message-effect / reaction catalogues, and the rule that the
// Secondary DNS handed to a buyer is never a public resolver.

func kbRows(kb map[string]any) [][]string {
	raw, _ := kb["inline_keyboard"].([][]map[string]any)
	out := make([][]string, 0, len(raw))
	for _, row := range raw {
		labels := make([]string, 0, len(row))
		for _, b := range row {
			labels = append(labels, b["text"].(string))
		}
		out = append(out, labels)
	}
	return out
}

func sectionRuntime(t *testing.T, scope string) (*WebServer, *salesBotRuntime) {
	t.Helper()
	ws, _, cleanup := setupTestWebServer(t)
	t.Cleanup(cleanup)
	ws.salesScope = scope
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(),
		state: &salesBotState{Users: map[string]*salesBotUser{}}, now: 1700000000}
	rt.state.Shop.ensure()
	rt.cfg.TrialEnabled = true
	return ws, rt
}

func TestTwoSectionMenuLayoutExact(t *testing.T) {
	_, rt := sectionRuntime(t, "")
	wantDNS := [][]string{
		{"⚡ خرید اشتراک DNS"},
		{"اشتراک‌های من", "کیف پول"},
		{"پشتیبانی", "سرویس تست"},
		{"بخش خرید پنل"},
		{"آموزش استفاده", "سوالات متداول"},
		{"زیرمجموعه‌گیری"},
	}
	wantPanel := [][]string{
		{"⚡ خرید پنل"},
		{"پنل‌های من", "کیف پول"},
		{"پشتیبانی", "سرویس تست"},
		{"بخش خرید اشتراک DNS"},
		{"آموزش استفاده", "سوالات متداول"},
		{"زیرمجموعه‌گیری"},
	}
	gotDNS := kbRows(rt.sectionKeyboard("fa", 7, menuSectionDNS))
	gotPanel := kbRows(rt.sectionKeyboard("fa", 7, menuSectionPanel))
	// Extras (language etc.) may follow the fixed rows; the first
	// six rows are the product layout, exactly.
	for name, pair := range map[string][2][][]string{
		"dns": {gotDNS, wantDNS}, "panel": {gotPanel, wantPanel},
	} {
		got, want := pair[0], pair[1]
		if len(got) < len(want) {
			t.Fatalf("%s rows = %v", name, got)
		}
		for i := range want {
			if strings.Join(got[i], "|") != strings.Join(want[i], "|") {
				t.Fatalf("%s row %d = %v, want %v", name, i, got[i], want[i])
			}
		}
	}
	// Default section is DNS; panel text carries both billing
	// models and no VPN/config wording.
	if rt.menuSectionOf(&salesBotUser{}) != menuSectionDNS {
		t.Fatal("default section is not DNS")
	}
	panelText := rt.sectionText("fa", menuSectionPanel)
	for _, must := range []string{"Pay as you go", "دستی", "DNS گیمینگ", "پنل نمایندگی"} {
		if !strings.Contains(panelText, must) {
			t.Fatalf("panel text missing %q:\n%s", must, panelText)
		}
	}
	for _, banned := range []string{"VPN", "کانفیگ", "تعرفه", "چه چیزی می‌خرید", "made by"} {
		if strings.Contains(panelText, banned) || strings.Contains(rt.sectionText("fa", menuSectionDNS), banned) {
			t.Fatalf("section text contains banned %q", banned)
		}
	}
}

func TestSectionSwitchEditsSameMessage(t *testing.T) {
	ws, rt := sectionRuntime(t, "")
	f := newFakeTelegram(t, ws)
	rt.bot.Token = "tok"
	rt.state.Users["7"] = &salesBotUser{ID: 7}
	rt.editChatID, rt.editMsgID = 7, 555
	rt.showSectionMenu(7, "fa", 7, menuSectionPanel, "")
	edits := f.find("editMessageText", "tok")
	sends := f.find("sendMessage", "tok")
	if len(edits) != 1 || len(sends) != 0 {
		t.Fatalf("switch: edits=%d sends=%d, want 1/0", len(edits), len(sends))
	}
	if edits[0].payload["message_id"] != float64(555) {
		t.Fatalf("edited wrong message: %v", edits[0].payload["message_id"])
	}
	if rt.state.Users["7"].MenuSection != menuSectionPanel {
		t.Fatal("section not persisted on the user")
	}
	// A fresh menu send carries the default fire effect.
	f.reset()
	rt.editMsgID = 0
	rt.showSectionMenu(7, "fa", 7, menuSectionDNS, "")
	sends = f.find("sendMessage", "tok")
	if len(sends) != 1 || sends[0].payload["message_effect_id"] != telegramEffectFireID {
		t.Fatalf("main menu send effect = %v", sends)
	}
}

func TestResellerBotHasNoPanelSection(t *testing.T) {
	_, rt := sectionRuntime(t, "reseller-1")
	rows := kbRows(rt.sectionKeyboard("fa", 7, menuSectionDNS))
	flat := ""
	for _, r := range rows {
		flat += strings.Join(r, " ") + "\n"
	}
	if strings.Contains(flat, "بخش خرید پنل") || strings.Contains(flat, "خرید پنل") {
		t.Fatalf("reseller menu leaks the panel section:\n%s", flat)
	}
	if rt.menuSectionOf(&salesBotUser{MenuSection: menuSectionPanel}) != menuSectionDNS {
		t.Fatal("reseller user resolved to the panel section")
	}
	// Even asking for the panel keyboard collapses via showSectionMenu.
	ws2, rt2 := sectionRuntime(t, "reseller-1")
	f := newFakeTelegram(t, ws2)
	rt2.bot.Token = "tok"
	rt2.state.Users["7"] = &salesBotUser{ID: 7}
	rt2.showSectionMenu(7, "fa", 7, menuSectionPanel, "")
	sends := f.find("sendMessage", "tok")
	if len(sends) != 1 || strings.Contains(sends[0].payload["text"].(string), "پنل نمایندگی") {
		t.Fatalf("reseller panel-section render leaked: %v", sends)
	}
}

func TestLegacyLayoutSurvives(t *testing.T) {
	_, rt := sectionRuntime(t, "")
	rt.shop().MenuLayout.Hidden = []string{"wallet", "tariff", "unknown_key"}
	rt.shop().MenuLayout.Order = []string{"referral", "buy", "tariff"}
	rt.shop().MenuLayout.Columns = 3
	rt.shop().CustomButtons = []salesCustomButton{{Label: "دکمهٔ من", URL: "https://example.com", Enabled: true}}
	rows := kbRows(rt.sectionKeyboard("fa", 7, menuSectionDNS))
	flat := ""
	for _, r := range rows {
		flat += strings.Join(r, "|") + "\n"
	}
	if strings.Contains(flat, "کیف پول") {
		t.Fatalf("hidden wallet still shown:\n%s", flat)
	}
	if !strings.Contains(flat, "⚡ خرید اشتراک DNS") || !strings.Contains(flat, "دکمهٔ من") {
		t.Fatalf("legacy layout broke the menu:\n%s", flat)
	}
	if rows[0][0] != "⚡ خرید اشتراک DNS" {
		t.Fatalf("legacy order reshuffled fixed rows: %v", rows)
	}
}

func TestEffectCatalogueComplete(t *testing.T) {
	if len(telegramEffects) != 122 {
		t.Fatalf("effects = %d, want 122", len(telegramEffects))
	}
	seen := map[string]bool{}
	free := 0
	for _, e := range telegramEffects {
		if seen[e.ID] || e.ID == "" || e.FA == "" || e.Emoji == "" {
			t.Fatalf("bad/duplicate effect %+v", e)
		}
		seen[e.ID] = true
		if e.Free {
			free++
		}
	}
	if free != 6 {
		t.Fatalf("free effects = %d, want 6", free)
	}
	if telegramEffects[0].ID != telegramEffectFireID || telegramEffectFireID != "5104841245755180586" {
		t.Fatal("fire effect id drifted")
	}
	if len(effectSections) != 16 {
		t.Fatalf("effect sections = %d, want 16", len(effectSections))
	}
	shop := &salesShopConfig{}
	shop.ensure()
	if shop.effectIDFor("main_menu") != telegramEffectFireID {
		t.Fatal("main menu default is not fire")
	}
	if shop.effectIDFor("buy_dns") != "" {
		t.Fatal("non-menu section has a default effect")
	}
	shop.MessageEffects = map[string]string{
		"main_menu": "off", "buy_dns": "bogus-id", "nope": telegramEffectFireID,
		"wallet": telegramEffects[10].ID,
	}
	shop.ensure()
	if shop.effectIDFor("main_menu") != "" {
		t.Fatal("explicit off on main menu not honoured")
	}
	if _, ok := shop.MessageEffects["buy_dns"]; ok {
		t.Fatal("unknown effect id survived sanitize")
	}
	if _, ok := shop.MessageEffects["nope"]; ok {
		t.Fatal("unknown section survived sanitize")
	}
	if shop.effectIDFor("wallet") != telegramEffects[10].ID {
		t.Fatal("valid stored effect lost")
	}
}

func TestEffectFallbackInlineAndQueue(t *testing.T) {
	ws, rt := sectionRuntime(t, "")
	f := newFakeTelegram(t, ws)
	rt.bot.Token = "tok"
	// Inline: first sendMessage refused (Premium effect), the same
	// message must land without the effect.
	f.fail = map[string]bool{"sendMessage": true}
	rt.markEffect("main_menu")
	if err := rt.sendHTML(7, "سلام", nil); err == nil {
		// fake fails every sendMessage; both attempts fail, but the
		// retry must have dropped the effect.
		t.Fatal("expected failure from the fake")
	}
	calls := f.find("sendMessage", "tok")
	if len(calls) != 2 {
		t.Fatalf("inline fallback calls = %d, want 2", len(calls))
	}
	if _, has := calls[0].payload["message_effect_id"]; !has {
		t.Fatal("first attempt carried no effect")
	}
	if _, has := calls[1].payload["message_effect_id"]; has {
		t.Fatal("retry still carried the refused effect")
	}
	// Queued (webhook) path: same fallback on flush.
	f.reset()
	queue := &[]telegramSendJob{{token: "tok", method: "sendMessage",
		payload: map[string]any{"chat_id": 7, "text": "سلام", "message_effect_id": telegramEffectFireID}}}
	ws.flushTelegramSends(context.Background(), queue)
	calls = f.find("sendMessage", "tok")
	if len(calls) != 2 {
		t.Fatalf("queue fallback calls = %d, want 2", len(calls))
	}
	if _, has := calls[1].payload["message_effect_id"]; has {
		t.Fatal("queued retry still carried the refused effect")
	}
}

func TestReactionCatalogueComplete(t *testing.T) {
	if len(telegramReactions) != 73 {
		t.Fatalf("reactions = %d, want 73", len(telegramReactions))
	}
	seen := map[string]bool{}
	for _, r := range telegramReactions {
		if seen[r.Emoji] || r.FA == "" {
			t.Fatalf("bad/duplicate reaction %+v", r)
		}
		seen[r.Emoji] = true
	}
	if got := normalizeReactionEmoji("❤️"); got != "❤" {
		t.Fatalf("variation selector not stripped: %q", got)
	}
	if got := normalizeReactionEmoji("👍🏽"); got != "👍" {
		t.Fatalf("skin tone not stripped: %q", got)
	}
	if got := normalizeReactionEmoji("🧪"); got != "" {
		t.Fatalf("invalid reaction accepted: %q", got)
	}
	shop := &salesShopConfig{Reactions: map[string]string{
		"message": "❤️", "buy": "🧪", "bogus": "🔥",
	}}
	shop.ensure()
	if shop.Reactions["message"] != "❤" {
		t.Fatalf("stored reaction not normalized: %v", shop.Reactions)
	}
	if _, ok := shop.Reactions["buy"]; ok {
		t.Fatal("invalid stored reaction survived")
	}
}

func TestSecondaryDNSNeverPublicResolver(t *testing.T) {
	ws, rt := sectionRuntime(t, "")
	_ = rt
	// Round 22: no second address of the same node means
	// honest single-address delivery, never a repeat.
	primary, secondary := ws.dnsPairForClient(nil, "203.0.113.10")
	if primary != "203.0.113.10" || secondary != "" {
		t.Fatalf("pair = %q/%q, want single-address", primary, secondary)
	}
	// A stored public resolver as the advertised IP is refused.
	primary, secondary = ws.dnsPairForClient(nil, "1.1.1.1")
	if isPublicResolver(primary) || isPublicResolver(secondary) {
		t.Fatalf("public resolver handed out: %q/%q", primary, secondary)
	}
	// Guide sanitize: stored public secondary/doh are repaired.
	g := &database.Gateway{ServerIP: "203.0.113.10",
		GuidePrimary: "8.8.8.8", GuideSecondary: "1.1.1.1",
		GuideDoHURL: "https://cloudflare-dns.com/dns-query", GuidePublicIP: "9.9.9.9"}
	ws.sanitizeGuideDNS(g)
	if g.GuidePrimary != "203.0.113.10" || g.GuideSecondary != "" {
		t.Fatalf("guide pair = %q/%q", g.GuidePrimary, g.GuideSecondary)
	}
	if g.GuideDoHURL != "" || isPublicResolver(g.GuidePublicIP) {
		t.Fatalf("guide doh/public ip not repaired: %q %q", g.GuideDoHURL, g.GuidePublicIP)
	}
	// Round 22: a stored secondary is kept only when it is the
	// serving node's distinct alternate address; a duplicate
	// or any other node's address becomes empty.
	if got := sanitizeSecondaryDNS("203.0.113.10", "198.51.100.7", "198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("serving-node alternate secondary replaced: %q", got)
	}
	if got := sanitizeSecondaryDNS("203.0.113.10", "198.51.100.7", ""); got != "" {
		t.Fatalf("foreign secondary not cleared: %q", got)
	}
	if got := sanitizeSecondaryDNS("203.0.113.10", "203.0.113.10", ""); got != "" {
		t.Fatalf("duplicate secondary not cleared: %q", got)
	}
	if got := sanitizeSecondaryDNS("203.0.113.10", "8.8.4.4", "198.51.100.7"); got != "198.51.100.7" {
		t.Fatalf("public secondary not replaced by alternate: %q", got)
	}
}

func TestPortalAndDeliverySecondary(t *testing.T) {
	ws, rt := sectionRuntime(t, "")
	// Round 18: 127.0.0.1 is never advertised as plain DNS, so
	// the delivery card needs a real public IP to show a pair.
	ws.settings.PublicIP = "203.0.113.10"
	client, err := ws.clients.CreateClient("Buyer", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Join(rt.dnsLines("fa", client), "\n")
	if strings.Contains(lines, "1.1.1.1") || strings.Contains(lines, "8.8.8.8") {
		t.Fatalf("delivery card hands out a public resolver:\n%s", lines)
	}
	if strings.Contains(lines, "Secondary DNS:") ||
		!strings.Contains(lines, "تک‌آدرس") {
		t.Fatalf("delivery card not honest single-address:\n%s", lines)
	}
	// Portal template carries no hard-coded public secondary.
	src, err := os.ReadFile("portal.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "1.1.1.1") || strings.Contains(string(src), "8.8.8.8") {
		t.Fatal("portal.go still hard-codes a public resolver")
	}
}

func TestFrontendCatalogueInSync(t *testing.T) {
	ts, err := os.ReadFile(filepath.Join("..", "..", "frontend", "src", "lib", "telegramEffects.ts"))
	if err != nil {
		t.Skipf("frontend catalogue not present: %v", err)
	}
	ids := regexp.MustCompile(`id: "(\d+)"`).FindAllStringSubmatch(string(ts), -1)
	if len(ids) != len(telegramEffects) {
		t.Fatalf("TS effects = %d, Go = %d", len(ids), len(telegramEffects))
	}
	for i, m := range ids {
		if m[1] != telegramEffects[i].ID {
			t.Fatalf("TS effect %d id %s != Go %s", i, m[1], telegramEffects[i].ID)
		}
	}
	helpers, err := os.ReadFile(filepath.Join("..", "..", "frontend", "src", "pages", "clients", "helpers.ts"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(helpers), "Secondary : 1.1.1.1") {
		t.Fatal("frontend delivery card still hard-codes 1.1.1.1 secondary")
	}
}
