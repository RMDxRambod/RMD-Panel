package web

import (
	"strings"
	"testing"
)

// Order UX: FAQ, comparable plan cards (monthly equivalent + validity
// start), transparent order status with order code, ready-made reject
// reason, and a fresh receipt that re-queues the same order.
func TestSalesBotOrderUX(t *testing.T) {
	ws, _, _, fake, cleanup := sbSetupBot(t)
	defer cleanup()
	secret := ws.loadSalesBot().WebhookSecret
	fake.reset()

	sbWebhook(t, ws, secret, sbMsgUpdate(1, 222, "buyer", "/start"))
	sbWebhook(t, ws, secret, sbCbUpdate(2, 222, "buyer", "rules:accept"))
	if fake.callbackDataIn(222, "menu:faq") == "" {
		t.Fatal("FAQ button missing from main menu")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(3, 222, "buyer", "menu:faq"))
	if text := fake.lastTextTo(222); !strings.Contains(text, "Frequently asked questions") ||
		!strings.Contains(text, "Send a new receipt") {
		t.Errorf("FAQ text incomplete: %q", text)
	}
	sbAssertBuyerClean(t, fake.allTextsTo(222))

	// Comparable cards: monthly equivalent + validity start.
	sbWebhook(t, ws, secret, sbCbUpdate(4, 222, "buyer", "menu:buy"))
	if text := fake.lastTextTo(222); !strings.Contains(text, "150,000") ||
		!strings.Contains(text, "/month") {
		t.Errorf("profile card missing monthly equivalent: %q", text)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(5, 222, "buyer", "profile:combined"))
	if text := fake.lastTextTo(222); !strings.Contains(text, "/month") ||
		!strings.Contains(text, "validity starts") {
		t.Errorf("variant card missing comparison lines: %q", text)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(6, 222, "buyer", "plan:combined-30"))
	pay := fake.lastCallbackDataIn(222, "pay:")
	sbWebhook(t, ws, secret, sbCbUpdate(7, 222, "buyer", pay))
	sbWebhook(t, ws, secret, sbMsgUpdate(8, 222, "buyer", "receipt text one"))
	orders := ws.loadSalesBotState().Orders
	if len(orders) != 1 {
		t.Fatalf("orders = %d, want 1", len(orders))
	}
	var order *salesBotOrder
	for _, o := range orders {
		order = o
	}
	code := sbOrderCode(order.ID)
	if text := fake.lastTextTo(222); !strings.Contains(text, code) {
		t.Errorf("order-placed card missing code %s: %q", code, text)
	}
	if text := fake.allTextsTo(111); !strings.Contains(text, code) {
		t.Errorf("admin card missing code %s", code)
	}

	// Reject opens the reason picker first; still pending.
	reject := fake.callbackDataIn(111, "order:reject:")
	sbWebhook(t, ws, secret, sbCbUpdate(9, 111, "admin", reject))
	if got := ws.loadSalesBotState().Orders[order.ID].Status; got != "pending" {
		t.Fatalf("status after reject tap = %q, want pending (picker)", got)
	}
	pick := fake.lastCallbackDataIn(111, "ord:rj:")
	if pick == "" {
		t.Fatal("reject reason picker missing")
	}
	sbWebhook(t, ws, secret, sbCbUpdate(10, 111, "admin", pick))
	got := ws.loadSalesBotState().Orders[order.ID]
	if got.Status != "rejected" || got.RejectReason != "receipt_unreadable" {
		t.Fatalf("after reason pick: status=%q reason=%q", got.Status, got.RejectReason)
	}
	if text := fake.lastTextTo(222); !strings.Contains(text, code) ||
		!strings.Contains(text, "not readable") {
		t.Errorf("buyer rejection missing code/reason: %q", text)
	}
	if fake.lastCallbackDataIn(222, "order:resend:") == "" {
		t.Fatal("fresh-receipt button missing")
	}

	// Orders list shows code + reason; fresh receipt re-queues.
	sbWebhook(t, ws, secret, sbCbUpdate(11, 222, "buyer", "menu:orders"))
	if text := fake.lastTextTo(222); !strings.Contains(text, code) ||
		!strings.Contains(text, "not readable") {
		t.Errorf("orders list missing code/reason: %q", text)
	}
	sbWebhook(t, ws, secret, sbCbUpdate(12, 222, "buyer", "order:resend:"+order.ID))
	sbWebhook(t, ws, secret, sbMsgUpdate(13, 222, "buyer", "receipt text two, readable"))
	got = ws.loadSalesBotState().Orders[order.ID]
	if got.Status != "pending" || got.ReceiptResubmits != 1 ||
		got.RejectReason != "" {
		t.Fatalf("after fresh receipt: status=%q resubmits=%d reason=%q",
			got.Status, got.ReceiptResubmits, got.RejectReason)
	}
	// Admin approves the re-queued order; exactly one subscription.
	sbWebhook(t, ws, secret, sbCbUpdate(14, 111, "admin", "order:approve:"+order.ID))
	clients, _ := ws.clients.ListClients()
	if len(clients) != 1 {
		t.Fatalf("clients after approval = %d, want 1", len(clients))
	}
	sbAssertBuyerClean(t, fake.allTextsTo(222))
}
