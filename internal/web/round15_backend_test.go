package web

// Round 15 backend regressions (web surface). Item numbers refer
// to the round-15 audit list.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Item 1: primary-admin reauth guesses accumulate in ONE tracker
// across password change, 2FA setup and LDAP settings; the block
// engages at the budget and a success clears it.
func TestRound15PrimaryReauthSharedLockout(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	ws.SetAuthSettings(&database.AuthSettings{})

	wrongConfig := func() int {
		return postJSON(t, h, "/api/config/server",
			`{"admin_password":"Kq4-amber-tunnel-road","current_password":"wrong-guess"}`, tok).Code
	}
	// 9 wrong guesses, then a correct current password (rejected
	// only by the new-password policy) clears the budget.
	for i := 0; i < 9; i++ {
		if code := wrongConfig(); code != http.StatusForbidden {
			t.Fatalf("wrong config guess %d = %d, want 403", i, code)
		}
	}
	w := postJSON(t, h, "/api/config/server",
		`{"admin_password":"short","current_password":"`+testAdminPassword+`"}`, tok)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("correct current + weak new = %d, want 400 policy", w.Code)
	}
	// Budget was cleared: 4 + 3 + 3 wrong guesses across three
	// surfaces reach the cap of 10 only in total.
	for i := 0; i < 4; i++ {
		if code := wrongConfig(); code != http.StatusForbidden {
			t.Fatalf("post-clear config guess %d = %d, want 403 (budget not cleared?)", i, code)
		}
	}
	for i := 0; i < 3; i++ {
		w := postJSON(t, h, "/api/auth/2fa/setup",
			`{"username":"admin","current_password":"wrong-guess"}`, tok)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong 2fa setup guess %d = %d, want 401", i, w.Code)
		}
	}
	for i := 0; i < 3; i++ {
		w := postJSON(t, h, "/api/auth/ldap",
			`{"current_password":"wrong-guess","enabled":"false"}`, tok)
		if w.Code != http.StatusForbidden {
			t.Fatalf("wrong ldap guess %d = %d, want 403", i, w.Code)
		}
	}
	// Cap reached across surfaces: even the correct password is
	// now refused with 429 on every surface.
	w = postJSON(t, h, "/api/auth/2fa/setup",
		`{"username":"admin","current_password":"`+testAdminPassword+`"}`, tok)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("correct setup after lockout = %d, want 429: %s", w.Code, w.Body.String())
	}
	if code := wrongConfig(); code != http.StatusTooManyRequests {
		t.Fatalf("config after lockout = %d, want 429", code)
	}
}

// Item 1 (code guessing): wrong TOTP codes at enable and disable
// spend the same budget and lock at the cap; the healthy flow
// still works before that.
func TestRound15TOTPCodeGuessingLockout(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	ws.SetAuthSettings(&database.AuthSettings{})

	// Setup with the right password, then guess the enable code.
	w := postJSON(t, h, "/api/auth/2fa/setup",
		`{"username":"admin","current_password":"`+testAdminPassword+`"}`, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("setup = %d %s", w.Code, w.Body.String())
	}
	secret, _ := decodeBody(t, w)["secret"].(string)
	if secret == "" {
		t.Fatal("setup returned no secret")
	}
	goodCode := codeFor(t, secret, totpStepStart())
	wrongCode := "000000"
	if wrongCode == goodCode {
		wrongCode = "111111"
	}
	for i := 0; i < 10; i++ {
		w := postJSON(t, h, "/api/auth/2fa/enable",
			`{"username":"admin","current_password":"`+testAdminPassword+`","code":"`+wrongCode+`"}`, tok)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong enable code %d = %d, want 401", i, w.Code)
		}
	}
	w = postJSON(t, h, "/api/auth/2fa/enable",
		`{"username":"admin","current_password":"`+testAdminPassword+`","code":"`+goodCode+`"}`, tok)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("correct enable code after lockout = %d, want 429", w.Code)
	}
	if ws.authSettings.TOTPEnabledNow() {
		t.Fatal("2FA enabled despite code-guessing lockout")
	}

	// Disable path: enroll for real on a fresh server, then guess
	// the disable code to the cap.
	ws2, h2, tok2, cleanup2 := authedServer(t)
	defer cleanup2()
	ws2.SetAuthSettings(&database.AuthSettings{})
	secret2 := enrollAndEnable(t, h2, tok2)
	// Sessions died at enable; log back in with a fresh code.
	loginCode := codeFor(t, secret2, totpStepStart())
	w2 := postJSON(t, h2, "/api/auth/login",
		`{"username":"admin","password":"`+testAdminPassword+`","code":"`+loginCode+`"}`, "")
	tok3, _ := decodeBody(t, w2)["token"].(string)
	if tok3 == "" {
		t.Fatalf("re-login under 2FA = %d %s", w2.Code, w2.Body.String())
	}
	wrong2 := "000000"
	if wrong2 == loginCode {
		wrong2 = "111111"
	}
	for i := 0; i < 10; i++ {
		w := postJSON(t, h2, "/api/auth/2fa/disable",
			`{"username":"admin","current_password":"`+testAdminPassword+`","code":"`+wrong2+`"}`, tok3)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("wrong disable code %d = %d, want 401", i, w.Code)
		}
	}
	if !ws2.authSettings.TOTPEnabledNow() {
		t.Fatal("2FA disabled by guessed codes")
	}
	w2 = postJSON(t, h2, "/api/auth/2fa/disable",
		`{"username":"admin","current_password":"`+testAdminPassword+`","code":"`+wrong2+`"}`, tok3)
	if w2.Code != http.StatusTooManyRequests {
		t.Fatalf("disable after lockout = %d, want 429", w2.Code)
	}
}

// Item 2: webhook management and key revoke/rate-raise from a
// dashboard session require reauth; API-key callers are unchanged.
func TestRound15SessionReauthWebhooksAndKeys(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	ws.SetAuthSettings(&database.AuthSettings{})
	pw := `"current_password":"` + testAdminPassword + `"`

	// Webhook create: session without reauth refused, with reauth ok.
	w := pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"bot","url":"http://127.0.0.1:9999/hook","events":["order.paid"]}`, tok, nil)
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Body.String(), "reauth_required") {
		t.Fatalf("session webhook create without reauth = %d %s", w.Code, w.Body.String())
	}
	if got := len(ws.db.LoadPublicAPIState().Webhooks); got != 0 {
		t.Fatalf("webhook created without reauth: %d", got)
	}
	w = pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"bot","url":"http://127.0.0.1:9999/hook","events":["order.paid"],`+pw+`}`, tok, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("session webhook create with reauth = %d %s", w.Code, w.Body.String())
	}
	whID, _ := pubData(t, w)["webhook"].(map[string]any)["id"].(string)
	if whID == "" {
		t.Fatal("no webhook id")
	}
	// PATCH / rotate / delete: same gate.
	if w := pubReq(t, h, "PATCH", "/api/v2/webhooks/"+whID, `{"name":"x"}`, tok, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("session webhook patch without reauth = %d", w.Code)
	}
	if w := pubReq(t, h, "PATCH", "/api/v2/webhooks/"+whID, `{"name":"x",`+pw+`}`, tok, nil); w.Code != http.StatusOK {
		t.Fatalf("session webhook patch with reauth = %d %s", w.Code, w.Body.String())
	}
	if w := pubReq(t, h, "POST", "/api/v2/webhooks/"+whID+"/rotate-secret", `{}`, tok, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("session webhook rotate without reauth = %d", w.Code)
	}
	if w := pubReq(t, h, "POST", "/api/v2/webhooks/"+whID+"/rotate-secret", `{`+pw+`}`, tok, nil); w.Code != http.StatusOK {
		t.Fatalf("session webhook rotate with reauth = %d %s", w.Code, w.Body.String())
	}
	if w := pubReq(t, h, "DELETE", "/api/v2/webhooks/"+whID, "", tok, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("session webhook delete without reauth = %d", w.Code)
	}
	// Header fallback for DELETE (proxies drop DELETE bodies).
	if w := pubReq(t, h, "DELETE", "/api/v2/webhooks/"+whID, "", tok,
		map[string]string{"X-Current-Password": testAdminPassword}); w.Code != http.StatusOK {
		t.Fatalf("session webhook delete with header reauth = %d %s", w.Code, w.Body.String())
	}
	// Master-key contract unchanged: no reauth fields needed.
	w = pubReq(t, h, "POST", "/api/v2/webhooks",
		`{"name":"bot","url":"http://127.0.0.1:9999/hook","events":["ping"]}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("master webhook create = %d %s", w.Code, w.Body.String())
	}
	masterWH, _ := pubData(t, w)["webhook"].(map[string]any)["id"].(string)
	if w := pubReq(t, h, "DELETE", "/api/v2/webhooks/"+masterWH, "", pubMasterKey, nil); w.Code != http.StatusOK {
		t.Fatalf("master webhook delete = %d %s", w.Code, w.Body.String())
	}

	// API key rate raise + revoke from a session.
	w = pubReq(t, h, "POST", "/api/v1/api-keys",
		`{"name":"bot","scopes":["read"],"rate_per_min":100}`, pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create key = %d %s", w.Code, w.Body.String())
	}
	keyID := ws.db.LoadPublicAPIState().Keys[0].ID
	if w := pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID, `{"rate_per_min":200}`, tok, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("session rate raise without reauth = %d %s", w.Code, w.Body.String())
	}
	// Lowering needs no reauth.
	if w := pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID, `{"rate_per_min":50}`, tok, nil); w.Code != http.StatusOK {
		t.Fatalf("session rate lower = %d %s", w.Code, w.Body.String())
	}
	// rate 0 = default 300: raising from 50 via 0 also gates.
	if w := pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID, `{"rate_per_min":0}`, tok, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("session rate raise via 0 without reauth = %d", w.Code)
	}
	if w := pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID, `{"rate_per_min":200,`+pw+`}`, tok, nil); w.Code != http.StatusOK {
		t.Fatalf("session rate raise with reauth = %d %s", w.Code, w.Body.String())
	}
	// Revoke: session gated, master unchanged.
	if w := pubReq(t, h, "POST", "/api/v1/api-keys/"+keyID+"/revoke", `{}`, tok, nil); w.Code != http.StatusUnauthorized {
		t.Fatalf("session revoke without reauth = %d", w.Code)
	}
	if ws.db.LoadPublicAPIState().Keys[0].RevokedAt != 0 {
		t.Fatal("key revoked without reauth")
	}
	if w := pubReq(t, h, "POST", "/api/v1/api-keys/"+keyID+"/revoke", `{`+pw+`}`, tok, nil); w.Code != http.StatusOK {
		t.Fatalf("session revoke with reauth = %d %s", w.Code, w.Body.String())
	}
}

// Item 3: settle re-checks Enabled under the cap lock — a disable
// landing while settle waits for the lock refuses the credit; an
// enabled panel settles and converts from trial.
func TestRound15SettleDisabledPanelTOCTOU(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	r := mtCreateReseller(t, h.ws, "r15-settle", database.NodeModeOwn, database.BillingTrial, 5)
	r.TelegramUserID = "424242"
	if err := h.ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())
	order := &salesBotOrder{
		ID: "ord-r15", Kind: "panel_wallet", TelegramUserID: 424242,
		Price: 50000, Status: "pending", CreatedAt: now,
	}

	// Hold the cap lock (as a concurrent disable would), start
	// settle, flip Enabled off in the DB, then release: settle
	// must re-read under the lock and refuse.
	unlock := lockResellerCaps(r.ID)
	done := make(chan error, 1)
	go func() { done <- rt.settlePanelOrder(order) }()
	time.Sleep(100 * time.Millisecond)
	if err := h.ws.db.MutateReseller(r.ID, func(fresh *database.Reseller) error {
		fresh.Enabled = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	unlock()
	if err := <-done; err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("settle into disabled panel = %v, want disabled refusal", err)
	}
	wallet, _ := h.ws.db.GetResellerWallet(r.ID)
	if wallet == nil || wallet.BalanceMicro != 0 {
		t.Fatalf("disabled panel credited: %+v", wallet)
	}
	if order.Status == "approved" {
		t.Fatal("order approved into disabled panel")
	}

	// Re-enable: the same order settles, credits once, converts
	// trial -> PAYG; a retry does not double-credit.
	if err := h.ws.db.MutateReseller(r.ID, func(fresh *database.Reseller) error {
		fresh.Enabled = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := rt.settlePanelOrder(order); err != nil {
		t.Fatalf("settle enabled panel: %v", err)
	}
	wallet, _ = h.ws.db.GetResellerWallet(r.ID)
	if wallet.BalanceMicro != 50000*paygMicro || wallet.BillingMode != database.BillingPayg {
		t.Fatalf("wallet after settle = %+v", wallet)
	}
	if err := rt.settlePanelOrder(order); err != nil {
		t.Fatalf("settle retry: %v", err)
	}
	wallet, _ = h.ws.db.GetResellerWallet(r.ID)
	if wallet.BalanceMicro != 50000*paygMicro {
		t.Fatalf("settle retry double-credited: %+v", wallet)
	}
}

// Item 4: inbox replay keeps unprocessed entries while the bot is
// disabled, a corrupt queue is never overwritten, and the cap
// refuses new entries instead of dropping the oldest.
func TestRound15SalesInboxFailClosed(t *testing.T) {
	h := newShopHarness(t)
	ctx := context.Background()
	update := salesBotUpdate{UpdateID: 9001}

	// Disabled bot: entry survives replay; re-enabled: processed
	// and removed.
	id, err := h.ws.appendSalesInbox("", update)
	if err != nil || id == "" {
		t.Fatalf("append = %q, %v", id, err)
	}
	bot := h.ws.loadMasterSalesBot()
	bot.Enabled = false
	if err := h.ws.saveSalesBot(bot); err != nil {
		t.Fatal(err)
	}
	h.ws.salesBotMu.Lock()
	h.ws.replaySalesInbox(ctx)
	h.ws.salesBotMu.Unlock()
	entries, err := h.ws.loadSalesInboxErr()
	if err != nil || len(entries) != 1 {
		t.Fatalf("disabled-bot replay dropped entry: %v %v", entries, err)
	}
	bot.Enabled = true
	if err := h.ws.saveSalesBot(bot); err != nil {
		t.Fatal(err)
	}
	h.ws.salesBotMu.Lock()
	h.ws.replaySalesInbox(ctx)
	h.ws.salesBotMu.Unlock()
	entries, err = h.ws.loadSalesInboxErr()
	if err != nil || len(entries) != 0 {
		t.Fatalf("enabled-bot replay kept entry: %v %v", entries, err)
	}

	// Corrupt queue: append/remove/replay all fail closed and the
	// stored bytes survive untouched.
	if err := h.ws.db.SetSetting(salesWebhookInboxKey, "garbage-queue"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ws.appendSalesInbox("", salesBotUpdate{UpdateID: 9002}); err == nil {
		t.Fatal("append over corrupt queue succeeded")
	}
	h.ws.removeSalesInbox("whatever")
	h.ws.salesBotMu.Lock()
	h.ws.replaySalesInbox(ctx)
	h.ws.salesBotMu.Unlock()
	var raw string
	if err := h.ws.db.GetSetting(salesWebhookInboxKey, &raw); err != nil || raw != "garbage-queue" {
		t.Fatalf("corrupt queue overwritten: %q %v", raw, err)
	}

	// Cap: full queue refuses new updates (redelivery), oldest
	// entry intact; a duplicate still dedupes.
	full := make([]salesInboxEntry, 0, salesWebhookInboxCap)
	for i := 0; i < salesWebhookInboxCap; i++ {
		rawUpd, _ := json.Marshal(salesBotUpdate{UpdateID: int64(10000 + i)})
		full = append(full, salesInboxEntry{
			ID: fmt.Sprintf("e%d", i), Update: rawUpd, At: time.Now().Unix(),
		})
	}
	if err := h.ws.db.SetSetting(salesWebhookInboxKey, full); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ws.appendSalesInbox("", salesBotUpdate{UpdateID: 99999}); err == nil {
		t.Fatal("append past cap succeeded (oldest would be dropped)")
	}
	entries, err = h.ws.loadSalesInboxErr()
	if err != nil || len(entries) != salesWebhookInboxCap || entries[0].ID != "e0" {
		t.Fatalf("cap queue mutated: len=%d err=%v", len(entries), err)
	}
	dupID, err := h.ws.appendSalesInbox("", salesBotUpdate{UpdateID: 10000})
	if err != nil || dupID != "e0" {
		t.Fatalf("duplicate at cap = %q, %v", dupID, err)
	}
}

// Item 5 (web half): the credit event is handed back for emission
// after paygMu/commit, and a burst emits in one batched append.
func TestRound15CreditEventAfterCommitAndBatchEmit(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	r := mtCreateReseller(t, h.ws, "r15-emit", database.NodeModeOwn, database.BillingPayg, 5)
	// Subscribed webhook, stored directly.
	err := h.ws.db.MutatePublicAPIState(func(st *database.PublicAPIState) error {
		st.Webhooks = append(st.Webhooks, database.PublicWebhook{
			ID: "wh-r15", URL: "http://127.0.0.1:9999/hook",
			Events: []string{"wallet.charged"}, Secret: "test-secret-123456",
			Enabled: true, CreatedAt: now, UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Pending variant: credit commits, no outbox entry yet.
	_, credited, event, err := h.ws.creditResellerWalletPending(r.ID, 10000, "charge", "ord-r15-a", now, "")
	if err != nil || !credited || event == nil {
		t.Fatalf("pending credit = credited=%v event=%v err=%v", credited, event, err)
	}
	if got := len(h.ws.db.LoadPublicAPIState().Outbox); got != 0 {
		t.Fatalf("event emitted before caller released locks: outbox=%d", got)
	}
	h.ws.emitPublicEvent(event.event, event.data)
	if got := len(h.ws.db.LoadPublicAPIState().Outbox); got != 1 {
		t.Fatalf("outbox after emit = %d, want 1", got)
	}
	// Batched burst: three events, three entries, one append.
	h.ws.emitPublicEvents([]pendingPublicEvent{
		{event: "wallet.charged", data: map[string]any{"n": 1}},
		{event: "wallet.charged", data: map[string]any{"n": 2}},
		{event: "wallet.charged", data: map[string]any{"n": 3}},
	})
	if got := len(h.ws.db.LoadPublicAPIState().Outbox); got != 4 {
		t.Fatalf("outbox after batch emit = %d, want 4", got)
	}
}

// Item 6: bulk charge + renewal are batched, idempotent on replay,
// and a crash-resume (marker already stamped) never re-extends.
func TestRound15BulkBatchedAndResumeSafe(t *testing.T) {
	h := newShopHarness(t)
	const users = 120
	h.seed(func(st *salesBotState) {
		for i := 0; i < users; i++ {
			id := int64(5000 + i)
			st.Users[fmt.Sprint(id)] = &salesBotUser{ID: id, Lang: "en"}
		}
	})
	res, err := panelDo(t, h.ws, "bulk_users", map[string]any{
		"mode": "bot", "amount": 1000, "days": 0,
		"confirm": true, "idempotency_key": "r15-bulk-charge",
	})
	if err != nil {
		t.Fatalf("bulk charge: %v", err)
	}
	if got := res.(map[string]any)["charged"]; got != users {
		t.Fatalf("charged = %v, want %d", got, users)
	}
	for i := 0; i < users; i++ {
		if u := h.user(int64(5000 + i)); u == nil || u.WalletBalance != 1000 {
			t.Fatalf("user %d balance = %+v", 5000+i, u)
		}
	}
	// Replay: no double charge.
	if _, err := panelDo(t, h.ws, "bulk_users", map[string]any{
		"mode": "bot", "amount": 1000, "days": 0,
		"confirm": true, "idempotency_key": "r15-bulk-charge",
	}); err != nil {
		t.Fatalf("bulk replay: %v", err)
	}
	if u := h.user(5000); u.WalletBalance != 1000 {
		t.Fatalf("replay double-charged: %d", u.WalletBalance)
	}

	// Renewals: three clients, one already marker-stamped by a
	// crashed earlier attempt of the same batch.
	var clientIDs []string
	baseExpiry := map[string]time.Time{}
	for i := 0; i < 3; i++ {
		c, err := h.ws.clients.CreateClient(fmt.Sprintf("r15-c%d", i), 30, "")
		if err != nil {
			t.Fatalf("create client: %v", err)
		}
		clientIDs = append(clientIDs, c.ID)
		baseExpiry[c.ID] = c.ExpiresAt
	}
	// Simulate the crash point: first client renewed + marker
	// stamped, journal never saved.
	if _, failed := h.ws.clients.RenewClientsBulkOnce(clientIDs[:1], 30, "r15-bulk-renew"); len(failed) != 0 {
		t.Fatalf("pre-stamp renewal failed: %v", failed)
	}
	h.seed(func(st *salesBotState) {
		for _, id := range clientIDs {
			st.Subscriptions[id] = &salesBotSubscription{PanelClientID: id}
		}
	})
	res, err = panelDo(t, h.ws, "bulk_users", map[string]any{
		"mode": "bot", "amount": 0, "days": 30,
		"confirm": true, "idempotency_key": "r15-bulk-renew",
	})
	if err != nil {
		t.Fatalf("bulk renew: %v", err)
	}
	if got := res.(map[string]any)["extended"]; got != 3 {
		t.Fatalf("extended = %v, want 3", got)
	}
	for _, id := range clientIDs {
		c, err := h.ws.clients.GetClient(id)
		if err != nil {
			t.Fatal(err)
		}
		want := baseExpiry[id].Add(30 * 24 * time.Hour)
		if diff := c.ExpiresAt.Sub(want); diff < -time.Minute || diff > time.Minute {
			t.Fatalf("client %s expiry = %v, want ~%v (double extension?)", id, c.ExpiresAt, want)
		}
	}
}

// Item 7: wallet ledger views are paginated in all three
// surfaces, defaulting to the latest page with totals alongside.
func TestRound15WalletTxPagination(t *testing.T) {
	ws, h, tok, cleanup := panelWeb(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "r15-page", database.NodeModeOwn, database.BillingPayg, 5)
	const total = 250
	for i := 0; i < total; i++ {
		err := ws.db.SaveResellerWalletTx(database.ResellerWalletTx{
			ID: fmt.Sprintf("tx-%04d", i), ResellerID: r.ID,
			AmountMicro: 1000, Kind: "charge", CreatedAt: now + int64(i),
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Admin view, default page: latest 200, ascending, with totals.
	w := authedGet(t, h, "/api/resellers/"+r.ID+"/wallet", tok)
	if w.Code != http.StatusOK {
		t.Fatalf("admin wallet = %d %s", w.Code, w.Body.String())
	}
	body := decodeBody(t, w)
	txs, _ := body["tx"].([]any)
	if len(txs) != 200 || body["tx_total"] != float64(total) ||
		body["tx_offset"] != float64(50) || body["tx_has_older"] != true ||
		body["tx_has_more"] != false {
		t.Fatalf("admin default page wrong: len=%d total=%v offset=%v older=%v more=%v",
			len(txs), body["tx_total"], body["tx_offset"], body["tx_has_older"], body["tx_has_more"])
	}
	if first, _ := txs[0].(map[string]any)["id"].(string); first != "tx-0050" {
		t.Fatalf("default page starts at %q, want tx-0050 (latest page)", first)
	}
	// Explicit paging from the oldest.
	w = authedGet(t, h, "/api/resellers/"+r.ID+"/wallet?limit=10&offset=0", tok)
	body = decodeBody(t, w)
	txs, _ = body["tx"].([]any)
	if len(txs) != 10 || body["tx_has_more"] != true || body["tx_has_older"] != false {
		t.Fatalf("explicit page wrong: len=%d more=%v older=%v", len(txs), body["tx_has_more"], body["tx_has_older"])
	}
	if first, _ := txs[0].(map[string]any)["id"].(string); first != "tx-0000" {
		t.Fatalf("explicit page starts at %q, want tx-0000", first)
	}
	// Public API view.
	w = pubReq(t, h, "GET", "/api/v2/resellers/"+r.ID+"/wallet", "", pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("public wallet = %d %s", w.Code, w.Body.String())
	}
	data := pubData(t, w)
	ptxs, _ := data["transactions"].([]any)
	if len(ptxs) != 200 || data["transactions_total"] != float64(total) ||
		data["has_older"] != true {
		t.Fatalf("public page wrong: len=%d total=%v older=%v",
			len(ptxs), data["transactions_total"], data["has_older"])
	}
	// Reseller self view.
	rtok := mtResellerToken(t, h, "r15-page")
	w = authedGet(t, h, "/api/reseller/wallet?limit=5", rtok)
	if w.Code != http.StatusOK {
		t.Fatalf("reseller wallet = %d %s", w.Code, w.Body.String())
	}
	body = decodeBody(t, w)
	txs, _ = body["tx"].([]any)
	if len(txs) != 5 || body["tx_total"] != float64(total) {
		t.Fatalf("reseller page wrong: len=%d total=%v", len(txs), body["tx_total"])
	}
}
