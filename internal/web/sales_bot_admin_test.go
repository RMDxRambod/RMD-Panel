package web

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The admin dashboard is button-first: a short status/stats card with
// glass-button sections, card lists, and step-by-step flows for
// reply/broadcast/block/backup/settings. No numeric chat id and no
// command list are shown to the admin.
func TestSalesBotAdminDashboardFlow(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret
	fake.reset()
	next := int64(0)
	msg := func(userID int64, username, text string) {
		next++
		sbWebhook(t, ws, secret, sbMsgUpdate(next, userID, username, text))
	}
	cb := func(userID int64, username, data string) {
		next++
		sbWebhook(t, ws, secret, sbCbUpdate(next, userID, username, data))
	}

	// Buyer accepts, orders (pending), and opens a support request.
	msg(222, "buyer", "/start")
	cb(222, "buyer", "rules:accept")
	cb(222, "buyer", "menu:buy")
	cb(222, "buyer", "profile:gaming")
	cb(222, "buyer", "plan:gaming-30")
	pay := fake.lastCallbackDataIn(222, "pay:")
	if pay == "" {
		t.Fatal("summary confirm missing")
	}
	cb(222, "buyer", pay)
	next++
	photo := fmt.Sprintf(`{"update_id":%d,"message":{"message_id":%d,"from":{"id":222,"username":"buyer","first_name":"Ali"},"chat":{"id":222,"type":"private"},"caption":"paid","photo":[{"file_id":"receipt-photo"}]}}`, next, next)
	sbWebhook(t, ws, secret, photo)
	cb(222, "buyer", "menu:support")
	msg(222, "buyer", "help me please")

	// Admin notifications: reply button, no numeric buyer id, no
	// command instruction.
	adminText := fake.allTextsTo(111)
	if strings.Contains(adminText, "<code>222</code>") || strings.Contains(adminText, "/reply") {
		t.Errorf("admin notification leaks numeric id or command:\n%s", adminText)
	}
	replyBtn := fake.callbackDataIn(111, "adm:reply:")
	if replyBtn == "" {
		t.Fatal("support reply button missing in admin notification")
	}

	// Dashboard (English first): clean card + every section button.
	fake.reset()
	msg(111, "admin", "/admin")
	dash := fake.lastTextTo(111)
	if !strings.Contains(dash, "Shop admin") {
		t.Fatalf("dashboard missing: %q", dash)
	}
	for _, leak := range []string{"chat_id", "دستورها", "/broadcast", "/backup",
		"/setalert", "/setcontact", "/block", "999"} {
		if strings.Contains(dash, leak) {
			t.Errorf("dashboard leaks %q:\n%s", leak, dash)
		}
	}
	for _, data := range []string{"adm:pending", "adm:requests", "adm:subs",
		"adm:users", "adm:support", "adm:broadcast", "adm:backup",
		"adm:settings", "menu:main"} {
		if fake.callbackDataIn(111, data) == "" {
			t.Errorf("dashboard button %s missing", data)
		}
	}

	// Persian dashboard after language switch.
	msg(111, "admin", "/language fa")
	msg(111, "admin", "/admin")
	if dash := fake.lastTextTo(111); !strings.Contains(dash, "مدیریت فروشگاه") ||
		strings.Contains(dash, "chat_id") {
		t.Errorf("fa dashboard wrong: %q", dash)
	}

	// Sections are card lists with actions and a back button; opening
	// them edits the same message.
	for _, section := range []struct{ data, want string }{
		{"adm:pending", "سفارش‌های در انتظار"},
		{"adm:requests", "درخواست‌ها"},
		{"adm:support", "پشتیبانی"},
		{"adm:subs", "اشتراک‌ها"},
		{"adm:users", "کاربران"},
	} {
		cb(111, "admin", section.data)
		if text := fake.lastTextTo(111); !strings.Contains(text, section.want) {
			t.Errorf("section %s text = %q, want %q", section.data, text, section.want)
		}
		if fake.lastCallbackDataIn(111, "adm:home") == "" {
			t.Errorf("section %s has no back button", section.data)
		}
	}
	if len(fake.find("editMessageText", "")) == 0 {
		t.Error("admin navigation did not edit the same message")
	}
	cb(111, "admin", "adm:users")
	if text := fake.lastTextTo(111); !strings.Contains(text, "@buyer") ||
		strings.Contains(text, "222") {
		t.Errorf("users list wrong: %q", text)
	}

	// A stranger cannot open the dashboard.
	fake.reset()
	cb(333, "evil", "adm:home")
	if strings.Contains(fake.allTextsTo(333), "مدیریت فروشگاه") {
		t.Error("stranger reached the admin dashboard")
	}

	// Reply flow: button -> typed answer -> buyer receives it.
	cb(111, "admin", replyBtn)
	if text := fake.lastTextTo(111); !strings.Contains(text, "پاسخ پشتیبانی") {
		t.Fatalf("reply guide missing: %q", text)
	}
	msg(111, "admin", "مشکل حل شد")
	if !strings.Contains(fake.allTextsTo(222), "مشکل حل شد") {
		t.Error("support reply did not reach the buyer")
	}
	for _, r := range ws.loadSalesBotState().Requests {
		if r.Status != "answered" {
			t.Errorf("request status = %s, want answered", r.Status)
		}
	}

	// Broadcast: guide -> preview -> confirm -> only then sent.
	cb(111, "admin", "adm:broadcast")
	if text := fake.lastTextTo(111); !strings.Contains(text, "پیام همگانی") {
		t.Fatalf("broadcast guide missing: %q", text)
	}
	msg(111, "admin", "اطلاعیه فروشگاه")
	if text := fake.lastTextTo(111); !strings.Contains(text, "پیش‌نمایش پیام همگانی") {
		t.Fatalf("broadcast preview missing: %q", text)
	}
	if strings.Contains(fake.allTextsTo(222), "اطلاعیه فروشگاه") {
		t.Error("broadcast sent before confirmation")
	}
	cb(111, "admin", "adm:broadcast:send")
	// Delivery is the async broadcast worker's job (round 6):
	// poll briefly instead of expecting it inside the request.
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(fake.allTextsTo(222), "اطلاعیه فروشگاه"); {
		if time.Now().After(deadline) {
			t.Error("broadcast did not reach the buyer after confirmation")
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Block needs confirmation; unblock is one tap from Users.
	cb(111, "admin", "adm:block:222")
	if text := fake.lastTextTo(111); !strings.Contains(text, "مسدود شود؟") {
		t.Fatalf("block confirm missing: %q", text)
	}
	if ws.loadSalesBotState().BlockedUsers["222"] {
		t.Error("user blocked before confirmation")
	}
	cb(111, "admin", "adm:block:go:222")
	if !ws.loadSalesBotState().BlockedUsers["222"] {
		t.Error("user not blocked after confirmation")
	}
	cb(111, "admin", "adm:unblock:222")
	if ws.loadSalesBotState().BlockedUsers["222"] {
		t.Error("user still blocked after unblock")
	}

	// Backup asks first; with the backup bot configured it sends the
	// encrypted document, otherwise friendly setup guidance.
	cb(111, "admin", "adm:backup")
	if text := fake.lastTextTo(111); !strings.Contains(text, "الان گرفته شود؟") {
		t.Fatalf("backup confirm missing: %q", text)
	}
	cb(111, "admin", "adm:backup:go")
	if text := fake.lastTextTo(111); !strings.Contains(text, "بکاپ هنوز تنظیم نشده") {
		t.Errorf("unconfigured backup guidance missing: %q", text)
	}
	_ = ws.db.SetSetting(backupBotSettingKey, backupBotSettings{
		Enabled: true, Token: sbTestToken2, Recipient: "111",
		Passphrase: "test-passphrase-123", IntervalHours: 24,
	})
	cb(111, "admin", "adm:backup:go")
	// Round 7: the backup runs outside salesBotMu; poll for the
	// result message + document.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if strings.Contains(fake.lastTextTo(111), "بکاپ رمزگذاری‌شده") &&
			len(fake.find("sendDocument", sbTestToken2)) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Errorf("backup result missing: %q docs=%d", fake.lastTextTo(111),
				len(fake.find("sendDocument", sbTestToken2)))
			break
		}
		time.Sleep(50 * time.Millisecond)
	}

	// Settings: card/prices/contact/alert/status with edit buttons,
	// and each edit flow saves through the same stored record.
	cb(111, "admin", "adm:settings")
	settings := fake.lastTextTo(111)
	for _, want := range []string{"6037-0000-0000-0000", "Holder", "150,000",
		"@YourSupport", "وضعیت ربات"} {
		if !strings.Contains(settings, want) {
			t.Errorf("settings missing %q:\n%s", want, settings)
		}
	}
	if strings.Contains(settings, "chat_id") || strings.Contains(settings, "999") {
		t.Errorf("settings leaks technical id:\n%s", settings)
	}
	for _, data := range []string{"adm:edit:card", "adm:edit:price:gaming-30",
		"adm:edit:contact", "adm:alert:here", "adm:alert:code"} {
		if fake.callbackDataIn(111, data) == "" {
			t.Errorf("settings button %s missing", data)
		}
	}

	cb(111, "admin", "adm:edit:price:gaming-30")
	if text := fake.lastTextTo(111); !strings.Contains(text, "قیمت فعلی") {
		t.Fatalf("price guide missing: %q", text)
	}
	msg(111, "admin", "۲۰۰۰۰۰")
	if text := fake.lastTextTo(111); !strings.Contains(text, "200,000") {
		t.Errorf("price edit not reflected: %q", text)
	}
	if got := ws.loadSalesBot().Plans[0].Price; got != 200000 {
		t.Errorf("stored plan price = %d, want 200000", got)
	}

	// Invalid price re-prompts instead of dropping the flow.
	cb(111, "admin", "adm:edit:price:gaming-30")
	msg(111, "admin", "abc")
	if text := fake.lastTextTo(111); !strings.Contains(text, "قیمت معتبر نیست") {
		t.Errorf("invalid price not re-prompted: %q", text)
	}
	cb(111, "admin", "adm:home")
	if text := fake.lastTextTo(111); !strings.Contains(text, "مدیریت فروشگاه") {
		t.Errorf("cancel did not return to dashboard: %q", text)
	}

	cb(111, "admin", "adm:edit:card")
	if text := fake.lastTextTo(111); !strings.Contains(text, "مرحلهٔ ۱ از ۲") {
		t.Fatalf("card step 1 missing: %q", text)
	}
	msg(111, "admin", "6037991122223333")
	if text := fake.lastTextTo(111); !strings.Contains(text, "مرحلهٔ ۲ از ۲") {
		t.Fatalf("card step 2 missing: %q", text)
	}
	msg(111, "admin", "Holder New")
	if text := fake.lastTextTo(111); !strings.Contains(text, "6037-9911-2222-3333") ||
		!strings.Contains(text, "Holder New") {
		t.Errorf("card edit not reflected: %q", text)
	}

	cb(111, "admin", "adm:edit:contact")
	msg(111, "admin", "@NewSupport")
	if text := fake.lastTextTo(111); !strings.Contains(text, "@NewSupport") {
		t.Errorf("contact edit not reflected: %q", text)
	}
	cb(111, "admin", "adm:alert:here")
	if text := fake.lastTextTo(111); !strings.Contains(text, "هشدارها") {
		t.Errorf("alert-here result missing: %q", text)
	}
	if got := ws.loadSalesBot().AdminID; got != "111" {
		t.Errorf("manager not registered to admin chat: %q", got)
	}
}
