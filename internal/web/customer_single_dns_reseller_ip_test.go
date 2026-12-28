package web

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Customer report (live): DNS Changer connects but does not work,
// Primary and Secondary were the same IP and the router rejected
// it, sub-resellers could not register an IP in the panel, and no
// game worked. Root causes fixed here:
//   - delivery/guide surfaces still spoke of a conditional
//     Secondary ("only if shown" / "enable a second address"), so
//     buyers filled the second field with a repeat of the Primary;
//   - reseller IP registration only existed inside the full client
//     edit, which re-validates node/plan/traffic/billing caps;
//   - a repeat portal registration skipped the gateway config
//     bump, and over-cap IP lists were trimmed oldest-first at the
//     node, dropping the address the buyer had just registered.

// Single-DNS everywhere: no surface hands out a Secondary, the
// status never claims a pair, and every guide says plainly that
// the second field always stays empty (router/phone/console/DNS
// Changer), with no conditional-secondary wording left.
func TestCustomerSingleDNSSecondFieldAlwaysEmpty(t *testing.T) {
	if got := dnsPairStatus("45.33.40.1", "45.33.40.2"); got != "single" {
		t.Fatalf("dnsPairStatus with distinct secondary = %q, want single", got)
	}
	if got := dnsPairStatus("45.33.40.1", "45.33.40.1"); got != "single" {
		t.Fatalf("dnsPairStatus duplicate = %q, want single", got)
	}
	g := &database.Gateway{ID: "gw", Enabled: true,
		ApprovalStatus:          database.GatewayApproved,
		ServerIP:                "45.33.40.1",
		LastReportedIP:          "45.33.40.1",
		LastReportedSecondaryIP: "45.33.40.1", // duplicate report
		GuidePrimary:            "45.33.40.1",
		GuideSecondary:          "45.33.40.1"}
	if p, s := gatewayDNSPair(g); p != "45.33.40.1" || s != "" {
		t.Fatalf("gateway pair = %q/%q, want primary only", p, s)
	}

	fa := portalBundle(portalLangFa)
	en := portalBundle(portalLangEn)
	guideFA := fa.SingleDNSNote + strings.Join(fa.PsSteps, " ") +
		strings.Join(fa.XboxSteps, " ") + strings.Join(fa.RouterSteps, " ") +
		strings.Join(fa.AndroidWifiSteps, " ") + fa.AndroidChangerNote
	guideEN := en.SingleDNSNote + strings.Join(en.PsSteps, " ") +
		strings.Join(en.XboxSteps, " ") + strings.Join(en.RouterSteps, " ") +
		strings.Join(en.AndroidWifiSteps, " ") + en.AndroidChangerNote
	for _, want := range []string{"DNS Changer", "خانهٔ دوم", "همیشه خالی", "تکرار نکنید"} {
		if !strings.Contains(guideFA, want) {
			t.Fatalf("FA guide missing %q:\n%s", want, guideFA)
		}
	}
	for _, want := range []string{"DNS Changer", "always leave the second field", "do not repeat the Primary"} {
		if !strings.Contains(guideEN, want) {
			t.Fatalf("EN guide missing %q:\n%s", want, guideEN)
		}
	}
	for _, banned := range []string{
		"اگر Secondary نمایش داده نشده", "فقط اگر نمایش داده شده",
		"آدرس دوم همان سرور را فعال کند",
		"if no Secondary is shown", "only if shown",
		"enable a second address",
	} {
		if strings.Contains(guideFA+guideEN, banned) {
			t.Fatalf("guide still carries conditional-secondary wording %q", banned)
		}
	}

	// Bot delivery card: Primary + explicit empty-second note,
	// never a Secondary line.
	ws, rt := sectionRuntime(t, "")
	ws.settings.PublicIP = "45.33.40.1"
	ws.settings.SecondaryPublicIP = "45.33.40.1"
	client, err := ws.clients.CreateClient("Buyer", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Join(rt.dnsLines("fa", client), "\n")
	if strings.Contains(lines, "Secondary DNS") ||
		!strings.Contains(lines, "خانهٔ دوم") ||
		!strings.Contains(lines, "همیشه خالی") {
		t.Fatalf("bot delivery card not single-DNS explicit:\n%s", lines)
	}

	// Admin/reseller gateway and settings outputs carry no
	// usable Secondary either, even with a legacy internal
	// second listener configured/reported.
	g.LastReportedSecondaryIP = "45.33.40.2"
	g.GuideSecondary = "45.33.40.2"
	view := ws.viewGateway(g, time.Now().Unix())
	if view.DNSSecondary != "" || view.LastReportedSecondaryIP != "" ||
		view.GuideSecondary != "" || view.DNSPairStatus != "single" {
		t.Fatalf("gateway view leaks secondary: %+v", view)
	}
	ws.settings.SecondaryPublicIP = "45.33.40.2"
	ws.settings.SetSecondaryServing(true)
	if sv := ws.settingsView(); sv.SecondaryPublicIP != "" ||
		sv.SecondaryServing || sv.DNSPairStatus != "single" {
		t.Fatalf("settings view leaks secondary: %+v", sv)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/settings",
		strings.NewReader(`{"secondary_public_ip":"45.33.40.2"}`))
	rec := httptest.NewRecorder()
	ws.handleSettings(rec, req)
	if rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "single-address") {
		t.Fatalf("settings secondary save = %d %s", rec.Code, rec.Body.String())
	}

	// Mini-app page never renders a secondary value.
	src, err := os.ReadFile("sales_miniapp_page.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "sb.dns_secondary") {
		t.Fatal("mini-app page still renders dns_secondary")
	}
	// Portal template never renders a secondary value either.
	src, err = os.ReadFile("portal.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(src), "{{.ServerDNSSecondary}}") ||
		strings.Contains(string(src), "if .ServerDNSSecondary") {
		t.Fatal("portal template still renders ServerDNSSecondary")
	}
}

// A sub-reseller registers/adds a manual IP for their own user
// directly, even when the full edit would dead-end on unrelated
// caps (legacy traffic cap here), at the device cap the new
// address replaces the oldest, the gateway config version bumps,
// and the next node snapshot carries the IP in the tenant. Another
// tenant can neither touch the user nor claim the address.
func TestCustomerResellerDirectIPRegistration(t *testing.T) {
	for _, want := range []string{
		`data-act="add-ip"`, "/ips", "addIp",
	} {
		if !strings.Contains(resellerPortalPage, want) {
			t.Fatalf("reseller portal lost direct IP registration %q", want)
		}
	}

	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	r1 := mtCreateReseller(t, ws, "cust-ip-a", database.NodeModeOwn, database.BillingLegacy, 0)
	// Hostile unrelated cap: the full edit refuses on this legacy
	// traffic cap; IP-only registration must not.
	r1.TrafficCapBytes = 1
	if err := ws.db.SaveReseller(*r1); err != nil {
		t.Fatal(err)
	}
	r19Node(t, ws, "gw-cust-a", r1.ID, "n-cust-a")
	tok1 := mtResellerToken(t, h, "cust-ip-a")
	r2 := mtCreateReseller(t, ws, "cust-ip-b", database.NodeModeOwn, database.BillingLegacy, 0)
	r19Node(t, ws, "gw-cust-b", r2.ID, "n-cust-b")
	tok2 := mtResellerToken(t, h, "cust-ip-b")

	client := mtClient(t, ws, r1.ID, "n-cust-a", true)
	stored, err := ws.db.GetClientRaw(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored.MaxClients = 1
	stored.AllowedIPs = []string{"45.33.41.1"}
	if err := ws.db.SaveClient(*stored); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()
	gwBefore, err := ws.db.GetGateway("gw-cust-a")
	if err != nil || gwBefore == nil {
		t.Fatalf("gateway before = %v %v", gwBefore, err)
	}

	w := mtReq(t, h, http.MethodPost, "/api/reseller/clients/"+client.ID+"/ips",
		`{"ip":"45.33.41.2"}`, tok1)
	if w.Code != http.StatusOK {
		t.Fatalf("direct IP register = %d %s", w.Code, w.Body.String())
	}
	stored, _ = ws.db.GetClientRaw(client.ID)
	if len(stored.AllowedIPs) != 1 || stored.AllowedIPs[0] != "45.33.41.2" {
		t.Fatalf("stored IPs after cap replace = %v, want [45.33.41.2]", stored.AllowedIPs)
	}
	gwAfter, _ := ws.db.GetGateway("gw-cust-a")
	if gwAfter.ConfigVersion <= gwBefore.ConfigVersion {
		t.Fatalf("gateway config version %d -> %d, want bump so the node re-pulls",
			gwBefore.ConfigVersion, gwAfter.ConfigVersion)
	}
	cfgRaw, _ := json.Marshal(ws.gatewayConfig(gwAfter, time.Now().Unix()))
	if !strings.Contains(string(cfgRaw), `"allowed_ips":["45.33.41.2"]`) ||
		!strings.Contains(string(cfgRaw), `"registered_ip":"45.33.41.2"`) ||
		strings.Contains(string(cfgRaw), "45.33.41.1") {
		t.Fatalf("node snapshot does not carry exactly the new IP: %s", cfgRaw)
	}

	// Repeat registration of the same address is idempotent.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/clients/"+client.ID+"/ips",
		`{"ip":"45.33.41.2"}`, tok1)
	if w.Code != http.StatusOK {
		t.Fatalf("repeat IP register = %d %s", w.Code, w.Body.String())
	}

	// Private/router address refused with the clear Persian error.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/clients/"+client.ID+"/ips",
		`{"ip":"192.168.1.9"}`, tok1)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "IP عمومی اینترنت") {
		t.Fatalf("private IP = %d %s", w.Code, w.Body.String())
	}

	// Isolation: the other tenant cannot register on this user,
	// and cannot claim the address for their own user.
	w = mtReq(t, h, http.MethodPost, "/api/reseller/clients/"+client.ID+"/ips",
		`{"ip":"45.33.41.9"}`, tok2)
	if w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant IP register = %d %s", w.Code, w.Body.String())
	}
	other := mtClient(t, ws, r2.ID, "n-cust-b", true)
	w = mtReq(t, h, http.MethodPost, "/api/reseller/clients/"+other.ID+"/ips",
		`{"ip":"45.33.41.2"}`, tok2)
	if w.Code != http.StatusBadRequest ||
		!strings.Contains(w.Body.String(), "قبلاً برای اشتراک دیگری") {
		t.Fatalf("duplicate claim = %d %s", w.Code, w.Body.String())
	}
	stored, _ = ws.db.GetClientRaw(client.ID)
	if len(stored.AllowedIPs) != 1 || stored.AllowedIPs[0] != "45.33.41.2" {
		t.Fatalf("refused registrations changed stored IPs: %v", stored.AllowedIPs)
	}
}

// A repeat portal registration (same IP again — the buyer's retry
// after a failed node delivery) still bumps the gateway config
// version, and an over-cap stored list reaches the node with the
// newest address, never the oldest.
func TestCustomerPortalReregisterBumpsAndNewestIPWins(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	pub := ws.BuildHandler()
	r19Node(t, ws, "gw-cust-portal", "", "n-cust-portal")
	client := mtClient(t, ws, "", "n-cust-portal", true)
	stored, err := ws.db.GetClientRaw(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored.RegisterSecret = "cust-register-secret"
	stored.MaxClients = 1
	stored.AllowedIPs = []string{"45.33.42.1", "45.33.42.2"} // over cap
	if err := ws.db.SaveClient(*stored); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()

	// Over-cap snapshot: newest wins in both tenant views.
	gw, _ := ws.db.GetGateway("gw-cust-portal")
	cfgRaw, _ := json.Marshal(ws.gatewayConfig(gw, time.Now().Unix()))
	if !strings.Contains(string(cfgRaw), `"allowed_ips":["45.33.42.2"]`) ||
		strings.Contains(string(cfgRaw), "45.33.42.1") {
		t.Fatalf("over-cap snapshot must carry newest IP only: %s", cfgRaw)
	}
	if got := sanitizeReportedIPs(
		[]string{"45.33.42.1", "45.33.42.2"}, 1); len(got) != 1 || got[0] != "45.33.42.2" {
		t.Fatalf("sanitizeReportedIPs = %v, want newest only", got)
	}

	body := fmt.Sprintf(`{"secret":%q,"ip":"45.33.42.2"}`, stored.RegisterSecret)
	for i := 0; i < 2; i++ {
		before, _ := ws.db.GetGateway("gw-cust-portal")
		w := mtReq(t, pub, http.MethodPost, "/ip/"+stored.Token, body, "")
		if w.Code != http.StatusOK {
			t.Fatalf("portal register #%d = %d %s", i, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"server_dns_secondary":""`) {
			t.Fatalf("portal register secondary not empty: %s", w.Body.String())
		}
		after, _ := ws.db.GetGateway("gw-cust-portal")
		if after.ConfigVersion <= before.ConfigVersion {
			t.Fatalf("register #%d: gateway config version %d -> %d, want bump every time",
				i, before.ConfigVersion, after.ConfigVersion)
		}
	}
}

// A client pointing at a deleted logical node must not dead-end
// IP registration: the saved IP applies in the internal engine
// and every gateway is bumped so external nodes re-pull and drop
// the orphan snapshot instead of serving stale tenant state.
func TestCustomerPortalRegisterIPDeletedNodeBumpsAllGateways(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	pub := ws.BuildHandler()
	r19Node(t, ws, "gw-cust-orphan", "", "n-cust-live")
	client := mtClient(t, ws, "", "n-cust-deleted", true)
	stored, err := ws.db.GetClientRaw(client.ID)
	if err != nil {
		t.Fatal(err)
	}
	stored.RegisterSecret = "cust-orphan-secret"
	stored.MaxClients = 1
	if err := ws.db.SaveClient(*stored); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()
	before, _ := ws.db.GetGateway("gw-cust-orphan")

	body := fmt.Sprintf(`{"secret":%q,"ip":"45.33.43.7"}`, stored.RegisterSecret)
	w := mtReq(t, pub, http.MethodPost, "/ip/"+stored.Token, body, "")
	if w.Code != http.StatusOK {
		t.Fatalf("portal register with deleted node = %d %s", w.Code, w.Body.String())
	}
	after, _ := ws.db.GetGateway("gw-cust-orphan")
	if after.ConfigVersion <= before.ConfigVersion {
		t.Fatalf("gateway config version %d -> %d, want bump-all for orphan client",
			before.ConfigVersion, after.ConfigVersion)
	}
	if got, ok := ws.clients.IsIPAllowed("45.33.43.7"); !ok || got == nil || got.ID != client.ID {
		t.Fatalf("registered IP not applied in internal engine: %v %v", got, ok)
	}
}
