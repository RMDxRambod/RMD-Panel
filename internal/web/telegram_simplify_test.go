package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"whiteprivatedns/internal/service"
)

// One Telegram manager: connect code registers the chat, every
// destination defaults to it, texts are prefilled with the effective
// default and saving a default stores no override.
func TestTelegramManagerSimplify(t *testing.T) {
	ws, h, tok, _, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret

	// Prefill: config carries effective texts, defaults are exposed
	// for reset, and the public contact is the single default field.
	view := ws.botView(ws.loadSalesBot())
	if view.Config.WelcomeFA != service.DefaultWelcomeFA ||
		view.Config.RulesFA != service.DefaultRulesFA ||
		view.Config.BroadcastFA != service.DefaultBroadcastFA ||
		view.Config.ReplyEN != service.DefaultReplyEN {
		t.Fatalf("texts not prefilled with defaults: %+v", view.Config)
	}
	if view.TextDefaults["welcome_fa"] != service.DefaultWelcomeFA {
		t.Fatal("text_defaults missing for reset")
	}
	if view.Config.RenewalContact != "@YourSupport" {
		t.Fatalf("public contact = %q", view.Config.RenewalContact)
	}

	// Saving the untouched defaults stores no override.
	cfg := view.Config
	service.StripSalesBotTextDefaults(&cfg)
	if cfg.WelcomeFA != "" || cfg.RulesFA != "" || cfg.BroadcastFA != "" ||
		cfg.ReplyFA != "" || cfg.SupportFA != "" {
		t.Fatalf("defaults not stripped: %+v", cfg)
	}

	// Connect code from the panel registers a new manager chat even
	// though its username is not the public contact.
	w := postJSON(t, h, "/api/settings/bot/connect-code", `{}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("connect-code = %d %s", w.Code, w.Body.String())
	}
	var issued struct {
		Code    string `json:"code"`
		Command string `json:"command"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &issued); err != nil || issued.Code == "" {
		t.Fatalf("connect-code body: %v %s", err, w.Body.String())
	}
	sbWebhook(t, ws, secret, sbMsgUpdate(900, 555, "shopowner", "/start"))
	sbWebhook(t, ws, secret, sbMsgUpdate(901, 555, "shopowner", issued.Command))
	bot := ws.loadSalesBot()
	if bot.AdminID != "555" || bot.ManagerUsername != "@shopowner" {
		t.Fatalf("manager not registered: %+v", bot)
	}

	// Destinations default to the manager; the stored alert override
	// (999 from setup) only affects alerts.
	rt := ws.newSalesBotRuntime(context.Background(), bot)
	if rt.destinationChatID("orders") != 555 ||
		rt.destinationChatID("renewal") != 555 ||
		rt.destinationChatID("alert") != 999 {
		t.Fatalf("destinations: orders=%d renewal=%d alert=%d",
			rt.destinationChatID("orders"), rt.destinationChatID("renewal"),
			rt.destinationChatID("alert"))
	}
	if !rt.isAdmin(555) {
		t.Fatal("manager is not admin")
	}

	// A settings save without admin_id never erases the manager, and
	// enabling without a manager is allowed (connect afterwards).
	sbSaveBot(t, h, tok, fmt.Sprintf(
		`{"enabled":true,"token":%q,"config":{"welcome_fa":%q}}`,
		sbTestToken1, service.DefaultWelcomeFA))
	bot = ws.loadSalesBot()
	if bot.AdminID != "555" {
		t.Fatalf("manager erased by save: %+v", bot)
	}
	if bot.WelcomeFA != "" {
		t.Fatalf("default welcome stored as override: %q", bot.WelcomeFA)
	}

	// Backup destination defaults to the manager.
	bview := ws.backupBotViewOf(ws.loadBackupBot())
	if bview.Recipient != "555" || bview.RecipientOverride != "" ||
		!bview.ManagerConnected {
		t.Fatalf("backup view: %+v", bview)
	}
	if got := ws.backupRecipient(ws.loadBackupBot()); got != "555" {
		t.Fatalf("backup recipient = %q, want manager", got)
	}

	// Broadcast/reply templates wrap the message.
	if got := sbApplyTemplate(service.DefaultBroadcastFA, "سلام"); !strings.Contains(got, "سلام") ||
		!strings.Contains(got, "اطلاعیه") {
		t.Fatalf("broadcast template: %q", got)
	}
}
