package web

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Round 77: product-surface audit (money/API/mini-app/portal),
// update lane and DNS/relay untouched.

// The /wallets/{scope}/{id}/adjust alias ignored action when
// amount was absent: {delta:-100, action:"credit"} debited.
func TestR77WalletsAdjustContradictoryAction(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	// Seed a balance so a debit would actually land.
	w := pubReq(t, h, http.MethodPost, "/api/v2/wallets/master/77/adjust",
		`{"delta":1000}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("seed = %d %s", w.Code, w.Body.String())
	}
	for _, body := range []string{
		`{"delta":-100,"action":"credit"}`,
		`{"delta":100,"action":"debit"}`,
		`{"delta":100,"action":"garbage"}`,
		`{"delta":-100,"action":"garbage"}`,
	} {
		w = pubReq(t, h, http.MethodPost, "/api/v2/wallets/master/77/adjust",
			body, pubMasterKey, nil)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("contradictory %s = %d %s", body, w.Code, w.Body.String())
		}
	}
	// Balance untouched, and agreeing fields still work.
	w = pubReq(t, h, http.MethodGet, "/api/v2/wallets/master/77", "", pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"balance_toman":1000`) {
		t.Fatalf("balance after refusals = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, http.MethodPost, "/api/v2/wallets/master/77/adjust",
		`{"delta":-100,"action":"debit"}`, pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"balance_toman":900`) {
		t.Fatalf("agreeing debit = %d %s", w.Code, w.Body.String())
	}
}

// "main" (host panel) and "master" (server panel) name the same
// central scope on both panels.
func TestR77MainScopeAlias(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()

	w := pubReq(t, h, http.MethodPost, "/api/v2/wallets/main/78/adjust",
		`{"delta":500}`, pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("main adjust = %d %s", w.Code, w.Body.String())
	}
	// Same wallet through the master name.
	w = pubReq(t, h, http.MethodGet, "/api/v2/wallets/master/78", "", pubMasterKey, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"balance_toman":500`) {
		t.Fatalf("master get = %d %s", w.Code, w.Body.String())
	}
	// Orders owner=main resolves instead of 404.
	w = pubReq(t, h, http.MethodGet, "/api/v2/orders?owner=main", "", pubMasterKey, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("orders owner=main = %d %s", w.Code, w.Body.String())
	}
}

// A signed initData with a negative user id mints no session.
func TestR77MiniAppNegativeUserID(t *testing.T) {
	token := "123456:test-token"
	now := time.Now()
	makeInit := func(id int64) string {
		user := fmt.Sprintf(`{"id":%d,"username":"x"}`, id)
		values := url.Values{}
		values.Set("auth_date", fmt.Sprint(now.Unix()))
		values.Set("query_id", "q1")
		values.Set("user", user)
		check := "auth_date=" + fmt.Sprint(now.Unix()) +
			"\nquery_id=q1\nuser=" + user
		secretMac := hmac.New(sha256.New, []byte("WebAppData"))
		secretMac.Write([]byte(token))
		mac := hmac.New(sha256.New, secretMac.Sum(nil))
		mac.Write([]byte(check))
		values.Set("hash", hex.EncodeToString(mac.Sum(nil)))
		return values.Encode()
	}
	if _, err := verifyInitData(makeInit(-5), token, now); err == nil {
		t.Fatal("negative telegram id accepted")
	}
	if _, err := verifyInitData(makeInit(0), token, now); err == nil {
		t.Fatal("zero telegram id accepted")
	}
	u, err := verifyInitData(makeInit(42), token, now)
	if err != nil || u == nil || u.ID != 42 {
		t.Fatalf("positive id = %+v err=%v", u, err)
	}
}

// Reseller portal: order_decide/broadcast_send report the real
// result, never a blanket "done" (main-panel parity).
func TestR77PortalHonestPanelAction(t *testing.T) {
	for _, want := range []string{
		"action==='order_decide'",
		"res.status!==want",
		"orderNotDone",
		"action==='broadcast_send'",
		"broadcastNone",
		"broadcastDropped",
	} {
		if !strings.Contains(resellerPortalPage, want) {
			t.Fatalf("portal page missing %q", want)
		}
	}
	// Both languages carry the new strings.
	for _, key := range []string{"orderNotDone:'", "broadcastNone:'", "broadcastDropped:'"} {
		if strings.Count(resellerPortalPage, key) != 2 {
			t.Fatalf("portal i18n %q count != 2 (fa+en)", key)
		}
	}
}
