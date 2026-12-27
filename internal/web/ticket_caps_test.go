package web

import (
	"fmt"
	"strings"
	"testing"
)

// Mini-app and bot ticket creation/reply enforce the same caps as
// the Public API (20 open per buyer, 200 messages per ticket), and
// a refusal creates no ticket/message and notifies no admin.
func TestTicketCapsMiniAppAndBot(t *testing.T) {
	h := newShopHarness(t)
	h.accept(222, "buyer")
	h.seed(func(st *salesBotState) {
		for i := int64(1); i <= ticketOpenPerUserMax; i++ {
			tk := &salesTicket{
				ID: i, TelegramUserID: 222, Username: "buyer",
				Status: "open", CreatedAt: 1, UpdatedAt: 1,
				Messages: []salesTicketMsg{{From: "buyer", Text: "x", At: 1}},
			}
			if i == ticketOpenPerUserMax {
				for len(tk.Messages) < ticketMessagesMax {
					tk.Messages = append(tk.Messages,
						salesTicketMsg{From: "buyer", Text: "x", At: 1})
				}
			}
			st.Tickets[fmt.Sprint(i)] = tk
		}
		st.NextTicketID = ticketOpenPerUserMax
	})
	init := h.initData(222, "buyer")
	if res := h.miniAPI(t, map[string]any{"init_data": init, "action": "accept_rules"}); res["ok"] != true {
		t.Fatalf("accept_rules = %v", res)
	}

	h.fake.reset()
	res := h.miniAPI(t, map[string]any{
		"init_data": init, "action": "ticket_create", "text": "one too many"})
	if res["ok"] == true || res["error"] != "ticket_open_limit" {
		t.Fatalf("miniapp ticket_create over cap = %v", res)
	}
	res = h.miniAPI(t, map[string]any{
		"init_data": init, "action": "ticket_reply",
		"ticket_id": ticketOpenPerUserMax, "text": "one too many"})
	if res["ok"] == true || res["error"] != "ticket_message_limit" {
		t.Fatalf("miniapp ticket_reply over cap = %v", res)
	}
	st := h.ws.loadSalesBotState()
	if len(st.Tickets) != ticketOpenPerUserMax {
		t.Fatalf("tickets = %d, want %d (refusal created one)",
			len(st.Tickets), ticketOpenPerUserMax)
	}
	if got := len(st.Tickets[fmt.Sprint(ticketOpenPerUserMax)].Messages); got != ticketMessagesMax {
		t.Fatalf("full ticket messages = %d, want %d", got, ticketMessagesMax)
	}
	if sent := h.fake.sentTo(111); len(sent) != 0 {
		t.Fatalf("admin notified on refused miniapp ticket: %v", sent)
	}

	// Bot path: same caps through the session flows.
	h.seed(func(st *salesBotState) {
		u := st.Users["222"]
		u.SessionState = "awaiting_ticket"
		u.Session = salesBotSession{}
	})
	h.fake.reset()
	h.msg(222, "buyer", "bot one too many")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "سقف") && !strings.Contains(text, "maximum") && !strings.Contains(text, "message limit") {
		t.Fatalf("bot ticket_create over cap reply = %q", text)
	}
	if got := len(h.ws.loadSalesBotState().Tickets); got != ticketOpenPerUserMax {
		t.Fatalf("tickets after bot refusal = %d", got)
	}
	if sent := h.fake.sentTo(111); len(sent) != 0 {
		t.Fatalf("admin notified on refused bot ticket: %v", sent)
	}

	h.seed(func(st *salesBotState) {
		u := st.Users["222"]
		u.SessionState = "awaiting_ticket_reply"
		u.Session = salesBotSession{TicketID: ticketOpenPerUserMax}
	})
	h.fake.reset()
	h.msg(222, "buyer", "bot reply one too many")
	if text := h.fake.lastTextTo(222); !strings.Contains(text, "سقف") && !strings.Contains(text, "maximum") && !strings.Contains(text, "message limit") {
		t.Fatalf("bot ticket_reply over cap reply = %q", text)
	}
	st = h.ws.loadSalesBotState()
	if got := len(st.Tickets[fmt.Sprint(ticketOpenPerUserMax)].Messages); got != ticketMessagesMax {
		t.Fatalf("full ticket messages after bot refusal = %d", got)
	}
	if sent := h.fake.sentTo(111); len(sent) != 0 {
		t.Fatalf("admin notified on refused bot reply: %v", sent)
	}
}
