package web

// Round-82 regressions: stock re-check on receipt resend and
// order approval, reseller password-change lockout, bot resend
// save-failure rollback, manual panel renewal during a sales
// pause, and LDAP fields withheld from non-admin 2FA status.

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

func r82Runtime(t *testing.T, ws *WebServer, now int64) *salesBotRuntime {
	t.Helper()
	rt := pocRuntime(ws, now)
	queue := []telegramSendJob{}
	rt.sendQueue = &queue
	return rt
}

// Bug 1: a rejected new order frees its stock slot; if another
// order takes the last slot, resending the receipt (bot and
// mini-app) and approving must not bypass the cap. Renewals are
// exempt and an order never counts against itself.
func TestRound82StockResendAndApprove(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	rt := r82Runtime(t, ws, now)
	plan := service.SalesPlan{ID: "p1", Name: "P", ProfilePlan: "gaming",
		Days: 30, Price: 50000, Enabled: true, StockLimit: 1}
	rt.cfg.Plans = []service.SalesPlan{plan}
	buyer := &salesBotUser{ID: 4242, WalletBalance: 1000000}
	rt.state.Users["4242"] = buyer

	rejected := &salesBotOrder{ID: "rej1", Kind: "new", PlanID: "p1",
		TelegramUserID: 4242, Status: "rejected", PayMethod: "card",
		Price: 50000, ListPrice: 50000, CreatedAt: now, UpdatedAt: now}
	rt.state.Orders[rejected.ID] = rejected
	// The last (only) slot is now held by another buyer.
	rt.state.Orders["other"] = &salesBotOrder{ID: "other", Kind: "new",
		PlanID: "p1", TelegramUserID: 9999, Status: "approved",
		CreatedAt: now, UpdatedAt: now}

	if !rt.orderStockExhausted(rejected) {
		t.Fatal("rejected new order does not see exhausted stock")
	}
	// Bot resend refuses and leaves the order rejected.
	buyer.SessionState = "awaiting_new_receipt"
	buyer.Session = salesBotSession{ResendOrderID: rejected.ID}
	rt.finishResendReceipt(4242, "fa", buyer, "receipt text", "", "")
	if rejected.Status != "rejected" || rejected.ReceiptResubmits != 0 {
		t.Fatalf("bot resend bypassed stock: %+v", rejected)
	}
	// Mini-app resend refuses the same way.
	if code := rt.resendReceiptMini(buyer, rejected.ID, "receipt text"); code != "plan_unavailable" {
		t.Fatalf("mini resend code = %q, want plan_unavailable", code)
	}
	if rejected.Status != "rejected" {
		t.Fatalf("mini resend bypassed stock: %+v", rejected)
	}

	// Approve refuses too: a pending new order over the cap stays
	// pending and unpaid, nothing provisions.
	pending := &salesBotOrder{ID: "pend1", Kind: "new", PlanID: "p1",
		TelegramUserID: 4242, Status: "pending", PayMethod: "card",
		Price: 50000, ListPrice: 50000, CreatedAt: now, UpdatedAt: now}
	rt.state.Orders[pending.ID] = pending
	rt.bot.AdminID = "111"
	rt.decideOrder(111, &tgCallback{ID: "cb-r82", From: &tgUser{ID: 111}},
		"order:approve:"+pending.ID)
	if pending.Status != "pending" || pending.Paid {
		t.Fatalf("approve bypassed stock: %+v", pending)
	}

	// Self is not counted: alone in a stock-1 plan, the pending
	// order still fits.
	delete(rt.state.Orders, "other")
	if rt.orderStockExhausted(pending) {
		t.Fatal("order counted against itself")
	}
	// Renewals neither consume stock nor are blocked by it.
	rt.state.Orders["ren"] = &salesBotOrder{ID: "ren", Kind: "renewal",
		PlanID: "p1", TelegramUserID: 9999, Status: "approved",
		CreatedAt: now, UpdatedAt: now}
	delete(rt.state.Orders, pending.ID)
	if rt.planStockExhausted(plan) {
		t.Fatal("renewal order consumed stock")
	}
	rt.state.Orders["other"] = &salesBotOrder{ID: "other", Kind: "new",
		PlanID: "p1", TelegramUserID: 9999, Status: "approved",
		CreatedAt: now, UpdatedAt: now}
	renewal := &salesBotOrder{ID: "rejren", Kind: "renewal", PlanID: "p1",
		TelegramUserID: 4242, Status: "rejected", PayMethod: "card",
		Price: 50000, ListPrice: 50000, CreatedAt: now, UpdatedAt: now}
	rt.state.Orders[renewal.ID] = renewal
	if rt.orderStockExhausted(renewal) {
		t.Fatal("renewal blocked by stock")
	}
	if code := rt.resendReceiptMini(buyer, renewal.ID, "renewal receipt"); code != "" {
		t.Fatalf("renewal resend code = %q, want success", code)
	}
	if renewal.Status != "pending" {
		t.Fatalf("renewal resend status = %q, want pending", renewal.Status)
	}
}

// Bug 3: a save failure in the bot resend rolls status, coupon,
// wallet share and session back; a retry then lands exactly once.
func TestRound82ResendSaveFailureRollback(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	rt := r82Runtime(t, ws, now)
	buyer := &salesBotUser{ID: 4243, WalletBalance: 100000}
	rt.state.Users["4243"] = buyer
	rt.state.Coupons["OFF10"] = &salesCoupon{Code: "OFF10", Kind: "percent",
		Value: 10, Enabled: true, CreatedAt: now}
	order := &salesBotOrder{ID: "rej82", Kind: "new", PlanID: "",
		TelegramUserID: 4243, Status: "rejected", PayMethod: "wallet_card",
		Price: 45000, ListPrice: 50000, DiscountCode: "OFF10",
		DiscountAmount: 5000, WalletUsed: 30000, WalletRefunded: true,
		ReceiptText: "old receipt", RejectReason: "bad_receipt",
		CreatedAt: now, UpdatedAt: now}
	rt.state.Orders[order.ID] = order
	buyer.SessionState = "awaiting_new_receipt"
	buyer.Session = salesBotSession{ResendOrderID: order.ID}

	rt.state.loadErr = errors.New("injected save failure")
	rt.finishResendReceipt(4243, "fa", buyer, "new receipt", "", "")
	if order.Status != "rejected" || order.ReceiptResubmits != 0 ||
		order.ReceiptText != "old receipt" || order.RejectReason != "bad_receipt" {
		t.Fatalf("order not rolled back: %+v", order)
	}
	if !order.WalletRefunded || buyer.WalletBalance != 100000 {
		t.Fatalf("wallet share not rolled back: refunded=%v balance=%d",
			order.WalletRefunded, buyer.WalletBalance)
	}
	if order.CouponCounted || rt.state.Coupons["OFF10"].UsedCount != 0 ||
		rt.state.Coupons["OFF10"].UsedBy["4243"] != 0 {
		t.Fatalf("coupon use not rolled back: counted=%v coupon=%+v",
			order.CouponCounted, rt.state.Coupons["OFF10"])
	}
	if buyer.SessionState != "awaiting_new_receipt" ||
		buyer.Session.ResendOrderID != order.ID {
		t.Fatalf("session not restored: %q %+v", buyer.SessionState, buyer.Session)
	}

	// Retry with a healthy save lands once: pending, one wallet
	// debit, one coupon use.
	rt.state.loadErr = nil
	rt.finishResendReceipt(4243, "fa", buyer, "new receipt", "", "")
	if order.Status != "pending" || order.ReceiptResubmits != 1 {
		t.Fatalf("retry did not land: %+v", order)
	}
	if buyer.WalletBalance != 70000 || order.WalletRefunded {
		t.Fatalf("retry wallet: balance=%d refunded=%v",
			buyer.WalletBalance, order.WalletRefunded)
	}
	if !order.CouponCounted || rt.state.Coupons["OFF10"].UsedCount != 1 {
		t.Fatalf("retry coupon: counted=%v used=%d",
			order.CouponCounted, rt.state.Coupons["OFF10"].UsedCount)
	}
}

// Bug 2: guessing the current password on the reseller
// password-change route spends the shared reauth budget keyed by
// IP+reseller; a correct password clears it, and another
// reseller from the same IP is unaffected.
func TestRound82ResellerPasswordLockout(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	mtCreateReseller(t, ws, "lock82a", database.NodeModeMaster, database.BillingPayg, 0)
	mtCreateReseller(t, ws, "lock82b", database.NodeModeMaster, database.BillingPayg, 0)
	tokA := mtResellerToken(t, h, "lock82a")
	tokB := mtResellerToken(t, h, "lock82b")

	change := func(tok, current, next string) int {
		w := mtReq(t, h, http.MethodPost, "/api/reseller/password",
			fmt.Sprintf(`{"current_password":%q,"new_password":%q}`, current, next), tok)
		return w.Code
	}
	// Nine wrong guesses, then the correct password (same-as-new
	// refusal proves reauth passed) clears the budget.
	for i := 0; i < 9; i++ {
		if code := change(tokA, "wrong-pass-1", "NewPass1234"); code != http.StatusForbidden {
			t.Fatalf("wrong guess %d = %d, want 403", i, code)
		}
	}
	if code := change(tokA, testAdminPassword, testAdminPassword); code != http.StatusBadRequest {
		t.Fatalf("correct current after 9 wrong = %d, want 400 (not locked)", code)
	}
	// Ten fresh wrong guesses exhaust the budget; even the
	// correct current password is then refused with 429 before
	// any change lands.
	for i := 0; i < 10; i++ {
		if code := change(tokA, "wrong-pass-1", "NewPass1234"); code != http.StatusForbidden {
			t.Fatalf("wrong guess %d after clear = %d, want 403", i, code)
		}
	}
	if code := change(tokA, testAdminPassword, "NewPass1234"); code != http.StatusTooManyRequests {
		t.Fatalf("locked correct current = %d, want 429", code)
	}
	// Another reseller from the same IP keeps its own budget.
	if code := change(tokB, testAdminPassword, "NewPass1234"); code != http.StatusOK {
		t.Fatalf("other reseller change = %d, want 200", code)
	}
	// And A is still locked (B's success did not clear A).
	if code := change(tokA, testAdminPassword, "NewPass1234"); code != http.StatusTooManyRequests {
		t.Fatalf("A after B success = %d, want 429", code)
	}
}

// Bug 4: during pause_panel an existing manual owner can renew
// their panel product (as the UI offers), while a new sale and a
// trial stay paused.
func TestRound82ManualRenewalDuringPause(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	pmSetProducts(t, ws, []panelProduct{pmManualProduct()})
	rt := r82Runtime(t, ws, now)
	panel := pmBuy(t, rt, 8201, "manual-30", 100000)
	endBefore := panel.PanelOfferExpiresAt

	rt.shop().PausePanel = true
	renewed := pmBuy(t, rt, 8201, "manual-30", 100000)
	if renewed.ID != panel.ID || renewed.PanelOfferExpiresAt != endBefore+30*86400 {
		t.Fatalf("paused renewal did not extend same panel: id=%s end=%d want %d",
			renewed.ID, renewed.PanelOfferExpiresAt, endBefore+30*86400)
	}
	// New sale stays paused.
	newBuyer := &salesBotUser{ID: 8202, WalletBalance: 1000000}
	rt.state.Users["8202"] = newBuyer
	if _, _, _, err := rt.createPanelOrderProduct(newBuyer, "panel",
		"manual-30", 100000, "wallet", "", ""); err == nil ||
		!strings.Contains(err.Error(), "paused") {
		t.Fatalf("new panel sale during pause: err=%v, want paused", err)
	}
	// Trial stays paused.
	trialBuyer := &salesBotUser{ID: 8203, WalletBalance: 1000000}
	rt.state.Users["8203"] = trialBuyer
	if _, _, _, err := rt.createPanelOrder(trialBuyer, "panel_trial",
		0, "free", "", ""); err == nil ||
		!strings.Contains(err.Error(), "paused") {
		t.Fatalf("trial during pause: err=%v, want paused", err)
	}
}

// Bug 5: viewer/operator reading /api/auth/2fa/status get only
// the TOTP fields; the LDAP directory layout stays admin-only.
func TestRound82Auth2FAStatusLDAPWithheldFromNonAdmin(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	ws.authSettings = &database.AuthSettings{
		TOTPEnabled: true, TOTPSecret: "JBSWY3DPEHPK3PXP",
		TOTPConfirmedAt: "2026-12-25T00:00:00Z",
		LDAPEnabled:     true, LDAPServerURL: "ldaps://ldap.example:636",
		LDAPBindDN: "cn=bind,dc=example", LDAPBaseDN: "dc=example",
		LDAPUserAttr: "uid", LDAPLoginMode: "both",
	}
	for _, tc := range []struct{ user, role string }{
		{"view82", roleViewer},
		{"op82", roleOperator},
	} {
		tok := ws.sessions.CreateFor(service.SessionIdentity{
			Username: tc.user, Role: tc.role})
		w := mtReq(t, h, http.MethodGet, "/api/auth/2fa/status", "", tok)
		if w.Code != http.StatusOK {
			t.Fatalf("%s status = %d %s", tc.role, w.Code, w.Body.String())
		}
		body := w.Body.String()
		if !strings.Contains(body, `"totp_enabled":true`) {
			t.Fatalf("%s status missing TOTP fields: %s", tc.role, body)
		}
		for _, leak := range []string{"ldap", "ldap.example", "cn=bind", "dc=example"} {
			if strings.Contains(body, leak) {
				t.Fatalf("%s status leaked %q: %s", tc.role, leak, body)
			}
		}
	}
	// Admin still sees the full snapshot. (Session minted
	// directly: TOTP is on, so a password login would demand a
	// code this test is not about.)
	adminTok := ws.sessions.CreateFor(service.SessionIdentity{
		Username: ws.primaryUsername(), Role: roleAdmin, Primary: true})
	w := mtReq(t, h, http.MethodGet, "/api/auth/2fa/status", "", adminTok)
	if w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), `"ldap_server_url":"ldaps://ldap.example:636"`) {
		t.Fatalf("admin status = %d %s", w.Code, w.Body.String())
	}
}
