package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Round 9 (portal): copying a reseller-owned client's delivery
// card dead-ended when the client was expired or the public
// portal was switched off — /api/sub/<token> 404ed and the panel
// refused the master-domain fallback. An owner session (admin /
// operator / the owning reseller) now fetches the per-client
// links in both states; the public route, a viewer session and
// another reseller keep the 404, and a reseller with no
// subscription domain gets empty links, never the master's.
func TestRound9OwnerDeliveryLinksExpiredAndPortalOff(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.master.ir"
	ws.settings.WebPort = 443
	// 1.0.69: DoH is advertised only with a valid cert + ready
	// listener covering the owner's domain.
	seedReadyTransport(t, ws, "sub.reseller.ir")
	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r9-owner", Username: "r9owner", Enabled: true,
		SubDomain: "sub.reseller.ir",
	}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveReseller(database.Reseller{
		ID: "r9-nodomain", Username: "r9nodomain", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	expired := database.Client{
		ID: "r9-expired", UUID: database.GenerateUUID(), Name: "expired owned",
		Token:           "r9expiredtoken0000000000000001",
		Enabled:         true,
		ExpiresAt:       time.Now().Add(-24 * time.Hour),
		RegisterSecret:  "secret-r9-expired",
		OwnerResellerID: "r9-owner",
	}
	if err := ws.db.SaveClient(expired); err != nil {
		t.Fatal(err)
	}
	noDomain := database.Client{
		ID: "r9-nodomain-client", UUID: database.GenerateUUID(), Name: "no domain owned",
		Token:           "r9nodomaintoken000000000000001",
		Enabled:         true,
		ExpiresAt:       time.Now().Add(30 * 24 * time.Hour),
		RegisterSecret:  "secret-r9-nodomain",
		OwnerResellerID: "r9-nodomain",
	}
	if err := ws.db.SaveClient(noDomain); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()

	adminTok := ws.sessions.CreateFor(service.SessionIdentity{Username: "admin", Role: roleAdmin, Primary: true})
	operatorTok := ws.sessions.CreateFor(service.SessionIdentity{Username: "op", Role: roleOperator})
	viewerTok := ws.sessions.CreateFor(service.SessionIdentity{Username: "view", Role: roleViewer})
	ownerTok := ws.sessions.CreateFor(service.SessionIdentity{Username: "reseller:r9-owner", Role: roleReseller})
	otherTok := ws.sessions.CreateFor(service.SessionIdentity{Username: "reseller:r9-nodomain", Role: roleReseller})

	fetch := func(token, session string) (int, map[string]any, string) {
		req := httptest.NewRequest(http.MethodGet, "/api/sub/"+token, nil)
		req.RemoteAddr = "198.51.100.62:12345"
		if session != "" {
			req.Header.Set("Authorization", "Bearer "+session)
		}
		w := httptest.NewRecorder()
		ws.buildAdminHandler().ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out, w.Body.String()
	}
	wantOwnerLinks := func(label string, code int, out map[string]any, body string) {
		t.Helper()
		if code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (%s)", label, code, body)
		}
		for _, key := range []string{"subscription_link", "register_link", "doh_url"} {
			link, _ := out[key].(string)
			if !strings.Contains(link, "sub.reseller.ir") {
				t.Errorf("%s: %s = %q, want owner domain", label, key, link)
			}
			if strings.Contains(link, "master.ir") {
				t.Errorf("%s: %s = %q leaks the master domain", label, key, link)
			}
		}
	}

	// Expired, portal on: public and viewer and other reseller
	// keep the 404; admin/operator/owning reseller get the links.
	if code, _, _ := fetch(expired.Token, ""); code != http.StatusNotFound {
		t.Errorf("public expired = %d, want 404", code)
	}
	if code, _, _ := fetch(expired.Token, viewerTok); code != http.StatusNotFound {
		t.Errorf("viewer expired = %d, want 404", code)
	}
	if code, _, _ := fetch(expired.Token, otherTok); code != http.StatusNotFound {
		t.Errorf("other reseller expired = %d, want 404", code)
	}
	code, out, body := fetch(expired.Token, adminTok)
	wantOwnerLinks("admin expired", code, out, body)
	code, out, body = fetch(expired.Token, operatorTok)
	wantOwnerLinks("operator expired", code, out, body)
	code, out, body = fetch(expired.Token, ownerTok)
	wantOwnerLinks("owner expired", code, out, body)

	// Portal switched off: same owner access, public still 404.
	ws.SetSubscriptionSettings(&database.SubscriptionSettings{})
	if err := ws.subSettings.Apply(database.SubscriptionSnapshot{
		Enabled: false, Port: 443, URIPath: "/sub", Title: "Off",
	}, nil); err != nil {
		t.Fatalf("Apply portal off: %v", err)
	}
	if ws.portalEnabled() {
		t.Fatal("portal still enabled after Apply(Enabled:false)")
	}
	if code, _, _ := fetch(expired.Token, ""); code != http.StatusNotFound {
		t.Errorf("public portal-off = %d, want 404", code)
	}
	if code, _, _ := fetch(noDomain.Token, ""); code != http.StatusNotFound {
		t.Errorf("public portal-off active = %d, want 404", code)
	}
	code, out, body = fetch(expired.Token, adminTok)
	wantOwnerLinks("admin portal-off expired", code, out, body)
	code, out, body = fetch(expired.Token, ownerTok)
	wantOwnerLinks("owner portal-off expired", code, out, body)

	// No owner domain: links come back empty, never master.
	code, out, body = fetch(noDomain.Token, adminTok)
	if code != http.StatusOK {
		t.Fatalf("admin no-domain = %d (%s)", code, body)
	}
	for _, key := range []string{"subscription_link", "register_link", "doh_url"} {
		if link, _ := out[key].(string); link != "" {
			t.Errorf("no-domain %s = %q, want empty (no master leak)", key, link)
		}
	}
	if strings.Contains(body, "master.ir") {
		t.Errorf("no-domain response leaks master domain: %s", body)
	}
}

// Round 9 (mini app page): every dynamic section is localized —
// no hardcoded Persian left in the render/message paths — and the
// tab bar answers arrow/Home/End keys with a roving tabindex.
func TestRound9MiniAppPageI18nAndTabKeys(t *testing.T) {
	page := miniAppHTML
	for _, frag := range []string{
		`t("panelUser"`, `t("panelCost"`, `t("trustChannel")`,
		`t("referralPercent"`, `t("noTxns")`, `t("noOrders")`,
		`statusLabel(orderStatus`, `statusLabel(ticketStatus`,
		`t("ticket")`, `t("support")`, `t("replySent")`,
		`t("totalAmount"`, `t("cardRemainingOnly"`, `t("payableAmount"`,
		`t("enterPanelAmount"`, `t("payFailed")`, `t("payLink")`,
		`t("redirecting")`, `t("doneDefault")`, `t("walletDeducted"`,
		`t("rulesAccepted")`, `t("discountLine"`, `t("couponValid"`,
		`t("panelTrialDone")`, `t("giftAdded"`, `t("noReferralLink"`,
		`t("enterTicket"`, `t("ticketCreated"`, `t("openInBot"`,
		`t("loginFailed")`, `t("copyManual")`, `t("busyWait"`,
		`t("badResponse")`, `t("connFailed")`, `serverMsg(r)`,
		// English strings exist for the dynamic sections.
		`panelUser:"Panel username:`, `noTxns:"No transactions."`,
		`ticket:"Ticket"`, `openInBot:"Open this page`,
		// Ticket list uses its own item, not the translator.
		`esc(tk.id)`, `tk.messages`,
		// Tab keyboard support.
		`"ArrowLeft","ArrowRight","Home","End"`,
		`b.tabIndex = b.dataset.tab===name ? 0 : -1`,
		`tabindex="-1" data-tab="wallet"`,
		`document.documentElement.dir==="rtl"`,
	} {
		if !strings.Contains(page, frag) {
			t.Errorf("mini app page missing %q", frag)
		}
	}
	for _, frag := range []string{
		"orderStatusFa", "ticketStatusFa", "esc(t.id)",
		`textContent = "نام کاربری`, `|| "تراکنشی نیست."`,
		`|| "سفارشی نیست."`, `placeholder="پاسخ"`,
	} {
		if strings.Contains(page, frag) {
			t.Errorf("mini app page still hardcodes %q", frag)
		}
	}
	// fa/en dictionaries carry the same keys.
	fa := page[strings.Index(page, "fa:{"):strings.Index(page, "\nen:{")]
	en := page[strings.Index(page, "\nen:{"):]
	for _, key := range []string{
		"panelUser", "panelCost", "trustChannel", "referralPercent",
		"noTxns", "noOrders", "walletShare", "remaining", "ticket",
		"support", "replySent", "totalAmount", "payFailed", "payLink",
		"doneDefault", "rulesAccepted", "discountLine", "couponValid",
		"giftAdded", "ticketCreated", "openInBot", "loginFailed",
		"copyManual", "busyWait", "badResponse", "connFailed",
	} {
		if !strings.Contains(fa, key+":") {
			t.Errorf("fa dictionary missing %s", key)
		}
		if !strings.Contains(en, key+":") {
			t.Errorf("en dictionary missing %s", key)
		}
	}
}
