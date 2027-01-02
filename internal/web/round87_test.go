package web

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/version"
)

// Round 87 item 1: a parallel batch of wrong passwords must get
// no more guesses than the sequential 3-failure budget, for both
// the admin login (KDF/LDAP path) and the reseller login.
func TestRound87ParallelLoginBatchCannotBypassLockout(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	reseller := mtCreateReseller(t, ws, "shop87login", database.NodeModeOwn, database.BillingLegacy, 0)
	_ = reseller

	batch := func(path, body string) map[int]int {
		const n = 24
		codes := make(chan int, n)
		var wg sync.WaitGroup
		for i := 0; i < n; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				req.RemoteAddr = "203.0.113.87:5555"
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				codes <- w.Code
			}()
		}
		wg.Wait()
		close(codes)
		out := map[int]int{}
		for c := range codes {
			out[c]++
		}
		return out
	}

	admin := batch("/api/auth/login", `{"username":"admin","password":"wrong-password-87"}`)
	if admin[http.StatusUnauthorized] != 3 {
		t.Fatalf("admin parallel guesses that reached verify = %d, want 3 (codes %v)",
			admin[http.StatusUnauthorized], admin)
	}
	if admin[http.StatusOK] != 0 {
		t.Fatalf("wrong password logged in: %v", admin)
	}
	// Locked now: even the correct password from the same
	// address is refused.
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.87:5555"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("correct login after lockout = %d, want 429: %s", w.Code, w.Body.String())
	}

	res := batch("/api/reseller/login", `{"username":"shop87login","password":"wrong-password-87"}`)
	if res[http.StatusUnauthorized] != 3 {
		t.Fatalf("reseller parallel guesses that reached verify = %d, want 3 (codes %v)",
			res[http.StatusUnauthorized], res)
	}
}

// Round 87 item 1 (other side): a legitimate user who mistypes
// twice and then succeeds is not locked, and the counter resets.
func TestRound87LoginSuccessClearsCounter(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	for round := 0; round < 2; round++ {
		for i := 0; i < 2; i++ {
			if w := login(t, h, "admin", "wrong-password-87"); w.Code != http.StatusUnauthorized {
				t.Fatalf("round %d wrong login = %d, want 401", round, w.Code)
			}
		}
		if w := login(t, h, "admin", testAdminPassword); w.Code != http.StatusOK {
			t.Fatalf("round %d correct login = %d, want 200: %s", round, w.Code, w.Body.String())
		}
	}
}

// Round 87 item 2: on a reseller's dedicated domain, an invalid
// token and an expired reseller subscription render the
// reseller/neutral brand — never the master brand, logo, slogan
// or version.
func TestRound87PortalErrorPagesDoNotLeakMasterBrand(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r87-owner", Username: "r87owner", Enabled: true,
		BrandName: "Shop87Brand", SubSlogan: "shop87 slogan",
		SubDomain: "shop87.reseller.ir",
	}); err != nil {
		t.Fatal(err)
	}
	ws.customDomainCache = nil
	expired := database.Client{
		ID: "r87-expired", UUID: database.GenerateUUID(), Name: "expired87",
		Token: "tok-r87-expired", Enabled: true,
		ExpiresAt:       time.Now().Add(-time.Hour),
		RegisterSecret:  "secret-r87",
		OwnerResellerID: "r87-owner",
	}
	if err := ws.db.SaveClient(expired); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()

	get := func(path, host string) (int, string) {
		req := httptest.NewRequest(http.MethodGet, path+"?lang=en", nil)
		req.Host = host
		req.RemoteAddr = "203.0.113.88:5555"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code, w.Body.String()
	}
	for _, tc := range []struct{ name, path, host string }{
		{"invalid token on reseller domain", "/sub/not-a-real-token-87", "shop87.reseller.ir"},
		{"expired reseller client on reseller domain", "/sub/" + expired.Token, "shop87.reseller.ir"},
		{"expired reseller client on panel host", "/sub/" + expired.Token, "panel.example.ir"},
		{"invalid token on panel host", "/sub/not-a-real-token-87", "panel.example.ir"},
	} {
		code, body := get(tc.path, tc.host)
		if code == http.StatusOK {
			t.Errorf("%s: status 200, want an error page", tc.name)
		}
		for _, leak := range []string{
			"RMD PANEL", "WhitePrivateDns", "rmd-panel-mark",
			"/sub-logo", version.Display(),
		} {
			if strings.Contains(body, leak) {
				t.Errorf("%s: master brand leak %q in page", tc.name, leak)
			}
		}
		if tc.host == "shop87.reseller.ir" && !strings.Contains(body, "Shop87Brand") {
			t.Errorf("%s: reseller brand missing from error page", tc.name)
		}
	}
}

// Round 87 item 3a: negative Telegram user ids are refused by the
// public wallet surfaces (path, body and the scoped alias).
func TestRound87PublicWalletRejectsNegativeTelegramID(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	for _, tc := range []struct{ method, path, body string }{
		{http.MethodGet, "/api/v1/wallet/-5", ""},
		{http.MethodPost, "/api/v2/wallet/-5/adjust", `{"delta":100}`},
		{http.MethodPost, "/api/v2/wallet/adjust", `{"user_id":-5,"delta":100}`},
		{http.MethodGet, "/api/v1/wallets/master/-5", ""},
		{http.MethodPost, "/api/v2/wallets/master/-5/adjust", `{"delta":100}`},
	} {
		w := pubReq(t, h, tc.method, tc.path, tc.body, pubMasterKey, nil)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s %s = %d, want 400: %s", tc.method, tc.path, w.Code, w.Body.String())
		}
	}
	// A positive id still works.
	if w := pubReq(t, h, http.MethodGet, "/api/v1/wallet/424242", "", pubMasterKey, nil); w.Code != http.StatusOK {
		t.Fatalf("positive wallet read = %d: %s", w.Code, w.Body.String())
	}
}

// Round 87 item 3b: order_decide must not answer ok when
// decideOrder refused the decision and the order did not change.
func TestRound87OrderDecideRefusalIsNotFakeSuccess(t *testing.T) {
	h := newShopHarness(t)
	now := time.Now().Unix()
	h.seed(func(st *salesBotState) {
		if st.Users == nil {
			st.Users = map[string]*salesBotUser{}
		}
		st.Users["222"] = &salesBotUser{ID: 222, Username: "buyer"}
		if st.Orders == nil {
			st.Orders = map[string]*salesBotOrder{}
		}
		// Provisioning orders cannot be rejected (the subscription
		// may already exist); decideOrder refuses and leaves the
		// status untouched.
		st.Orders["ord87-prov"] = &salesBotOrder{
			ID: "ord87-prov", Kind: "dns", TelegramUserID: 222,
			Price: 100000, PayMethod: "card", Status: "provisioning",
			CreatedAt: now, UpdatedAt: now,
		}
		st.Orders["ord87-pending"] = &salesBotOrder{
			ID: "ord87-pending", Kind: "topup", TelegramUserID: 222,
			Price: 50000, PayMethod: "card", Status: "pending",
			CreatedAt: now, UpdatedAt: now,
		}
	})

	_, err := panelDo(t, h.ws, "order_decide",
		map[string]any{"id": "ord87-prov", "action": "reject"})
	if err == nil {
		t.Fatal("order_decide reject of provisioning order reported success")
	}
	if pe, ok := err.(*panelActionError); !ok || pe.status != http.StatusConflict {
		t.Fatalf("order_decide refusal err = %v, want 409 panel error", err)
	}
	if got := h.ws.loadSalesBotState().Orders["ord87-prov"].Status; got != "provisioning" {
		t.Fatalf("refused order status = %q, want unchanged provisioning", got)
	}

	// A decision that does land still succeeds.
	out, err := panelDo(t, h.ws, "order_decide",
		map[string]any{"id": "ord87-pending", "action": "reject"})
	if err != nil {
		t.Fatalf("order_decide reject pending: %v", err)
	}
	if fmt.Sprint(out) == "" || h.ws.loadSalesBotState().Orders["ord87-pending"].Status != "rejected" {
		t.Fatalf("pending reject did not land: out=%v", out)
	}
}

// Round 87 item 1 (LDAP): the reservation is claimed before the
// directory bind, so a parallel batch gets at most the budgeted
// number of LDAP guesses too — the bind latency is not a bypass.
func TestRound87ParallelLDAPBatchCannotBypassLockout(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.SetAuthSettings(&database.AuthSettings{})
	fake := &fakeLDAP{failAll: true}
	ws.SetLDAPAuthenticator(fake)
	h := ws.buildAdminHandler()
	if err := ws.authSettings.SetLDAP(true, "ldaps://dir.example:636",
		"cn=svc,dc=example,dc=com", "svc-secret",
		"ou=people,dc=example,dc=com", "uid", "ldap",
		func(a *database.AuthSettings) error { return ws.db.SetSetting("auth", a) }); err != nil {
		t.Fatalf("SetLDAP: %v", err)
	}

	const n = 24
	codes := make(chan int, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/api/auth/login",
				strings.NewReader(`{"username":"admin","password":"wrong-password-87"}`))
			req.Header.Set("Content-Type", "application/json")
			req.RemoteAddr = "203.0.113.89:5555"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			codes <- w.Code
		}()
	}
	wg.Wait()
	close(codes)
	unauthorized := 0
	for c := range codes {
		if c == http.StatusUnauthorized {
			unauthorized++
		}
	}
	fake.mu.Lock()
	calls := len(fake.calls)
	fake.mu.Unlock()
	if calls != 3 || unauthorized != 3 {
		t.Fatalf("LDAP guesses = %d binds / %d 401s, want exactly the 3-attempt budget", calls, unauthorized)
	}
}
