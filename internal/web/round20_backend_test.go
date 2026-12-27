package web

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 20 feature: subscription subdomain != DoT hostname.
// acme-set validates server-side before any mutation.
func TestRound20AcmeSetValidation(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.master.ir"
	now := time.Now().Unix()
	reseller := database.Reseller{ID: "r1", Username: "r1", Enabled: true,
		NodeMode: database.NodeModeOwn, SubDomain: "shop.reseller.ir",
		CreatedAt: now, UpdatedAt: now}
	if err := db.SaveReseller(reseller); err != nil {
		t.Fatal(err)
	}
	other := database.Reseller{ID: "r2", Username: "r2", Enabled: true,
		NodeMode: database.NodeModeOwn, SubDomain: "taken.other.ir",
		CreatedAt: now, UpdatedAt: now}
	if err := db.SaveReseller(other); err != nil {
		t.Fatal(err)
	}
	gw := database.Gateway{ID: "gw1", Name: "turkey", OwnerResellerID: "r1",
		Enabled: true, ApprovalStatus: database.GatewayApproved,
		ServerIP: "203.0.113.10", ConfigVersion: 1,
		CreatedAt: now, UpdatedAt: now}
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	reject := []struct{ domain, want string }{
		{"shop.reseller.ir", "همان دامنهٔ اشتراک"},
		{"SHOP.reseller.ir.", "همان دامنهٔ اشتراک"},
		{"panel.master.ir", "پنل اصلی"},
		{"dot.panel.master.ir", "پنل اصلی"},
		{"master.ir", "پنل اصلی"},
		{"taken.other.ir", "قبلاً"},
		{"not a host", "معتبر نیست"},
		{"https://dot.reseller.ir", "معتبر نیست"},
	}
	for _, tc := range reject {
		g, _ := db.GetGateway("gw1")
		_, err := ws.gatewayAction(g, "acme-set",
			map[string]any{"acme_domain": tc.domain}, now)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("acme-set %q err = %v, want containing %q", tc.domain, err, tc.want)
		}
		stored, _ := db.GetGateway("gw1")
		if stored.ACMEDomain != "" || stored.ACMESeq != 0 ||
			stored.ConfigVersion != 1 {
			t.Fatalf("rejected acme-set %q mutated gateway: %+v", tc.domain, stored)
		}
	}
	// Valid separate hostname: stored, seq bumped, DoT enabled.
	g, _ := db.GetGateway("gw1")
	if _, err := ws.gatewayAction(g, "acme-set", map[string]any{
		"acme_domain": "Dot.Reseller.Ir.", "acme_email": "ops@reseller.ir",
	}, now); err != nil {
		t.Fatal(err)
	}
	stored, _ := db.GetGateway("gw1")
	if stored.ACMEDomain != "dot.reseller.ir" || stored.ACMESeq != 1 ||
		stored.ACMEStatus != "requested" || stored.DoTEnabled == nil || !*stored.DoTEnabled {
		t.Fatalf("stored after acme-set = %+v", stored)
	}
	// Reverse conflict: subscription subdomain may not become
	// the DoT hostname.
	if _, err := ws.validateResellerSubDomain("r1", "dot.reseller.ir"); err == nil ||
		!strings.Contains(err.Error(), "Private DNS") {
		t.Fatalf("reverse conflict err = %v", err)
	}
	// Shared multi-panel hostname reported by the node: a
	// different name is refused actionably; the same name works;
	// clearing is refused with the real path.
	stored.TransportHostname = "shared.gateway.ir"
	stored.TransportShared = true
	if err := db.SaveGateway(*stored); err != nil {
		t.Fatal(err)
	}
	g, _ = db.GetGateway("gw1")
	_, err := ws.gatewayAction(g, "acme-set",
		map[string]any{"acme_domain": "dot.reseller.ir"}, now)
	if err == nil || !strings.Contains(err.Error(), "shared.gateway.ir") ||
		!strings.Contains(err.Error(), "همان hostname را ثبت کنید") {
		t.Fatalf("shared conflict err = %v", err)
	}
	g, _ = db.GetGateway("gw1")
	if _, err := ws.gatewayAction(g, "acme-set",
		map[string]any{"acme_domain": "shared.gateway.ir"}, now); err != nil {
		t.Fatalf("same shared hostname refused: %v", err)
	}
	g, _ = db.GetGateway("gw1")
	_, err = ws.gatewayAction(g, "acme-set",
		map[string]any{"acme_domain": ""}, now)
	if err == nil || !strings.Contains(err.Error(), "shared.gateway.ir") {
		t.Fatalf("clear shared err = %v", err)
	}
}

// Round 20: ready hostname in reseller view + buyer contract,
// stale heartbeat never ready, cross-reseller access closed,
// no master leak.
func TestRound20DotViewAndBuyerContract(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.master.ir"
	now := time.Now().Unix()
	for _, r := range []database.Reseller{
		{ID: "r1", Username: "r1", Enabled: true, NodeMode: database.NodeModeOwn,
			SubDomain: "shop.reseller.ir", CreatedAt: now, UpdatedAt: now},
		{ID: "r2", Username: "r2", Enabled: true, NodeMode: database.NodeModeOwn,
			SubDomain: "shop2.reseller.ir", CreatedAt: now, UpdatedAt: now},
	} {
		if err := db.SaveReseller(r); err != nil {
			t.Fatal(err)
		}
	}
	gw := database.Gateway{ID: "gw1", Name: "turkey", OwnerResellerID: "r1",
		Enabled: true, ApprovalStatus: database.GatewayApproved,
		ServerIP: "203.0.113.10", ConfigVersion: 1,
		ACMEDomain: "dot.reseller.ir", TransportHostname: "shared.gateway.ir",
		TransportShared: true, TransportsAvail: true, DoTRunning: true, DoHRunning: true,
		DoHProbeOK: true, DoTProbeOK: true, ProbeCheckedAt: now, ExternalDoHProbeOK: true, ExternalDoTProbeOK: true, ExternalProbeCheckedAt: now,
		CertNotAfter: now + 86400, LastHeartbeatAt: now,
		LastReportedStatus: "offline", LastHealthStatus: "serving",
		CreatedAt: now, UpdatedAt: now}
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	node := database.LogicalNode{ID: "node1", GatewayID: "gw1", TenantID: "t1",
		Name: "turkey", Enabled: true, Plan: "gaming", CreatedAt: now, UpdatedAt: now}
	if err := db.SaveLogicalNode(node); err != nil {
		t.Fatal(err)
	}
	// View: shared hostname wins, ready, A record guide, and a
	// recovering node (state offline + health serving + fresh
	// heartbeat) reads online, not unhealthy.
	v := ws.viewGateway(&gw, now)
	if v.DotHostname != "shared.gateway.ir" || !v.DotReady || !v.DotShared {
		t.Fatalf("view dot = %q ready=%v shared=%v", v.DotHostname, v.DotReady, v.DotShared)
	}
	if v.DotDNSRecord == nil || v.DotDNSRecord.Type != "A" ||
		v.DotDNSRecord.Name != "shared.gateway.ir" ||
		v.DotDNSRecord.Value != "203.0.113.10" {
		t.Fatalf("dns record = %+v", v.DotDNSRecord)
	}
	if !strings.Contains(v.DotGuide, "shared.gateway.ir") {
		t.Fatalf("guide = %q", v.DotGuide)
	}
	if !v.Online || v.Status != "online" {
		t.Fatalf("recovering node online=%v status=%q", v.Online, v.Status)
	}
	// Buyer of r1 sees the shared hostname.
	client := &database.Client{ID: "c1", Name: "buyer", NodeID: "node1",
		OwnerResellerID: "r1", Enabled: true}
	c := ws.privateDNSForClient(client)
	if c.Hostname != "shared.gateway.ir" || !c.Ready || !c.DoTReady ||
		c.DoHURL != "https://shared.gateway.ir:8443/dns-query" {
		t.Fatalf("buyer contract = %+v", c)
	}
	if strings.Contains(c.Hostname+c.DoHURL, "master.ir") {
		t.Fatalf("master leaked: %+v", c)
	}
	// Buyer of r2 on r1's node: cross-access closed.
	foreign := &database.Client{ID: "c2", Name: "foreign", NodeID: "node1",
		OwnerResellerID: "r2", Enabled: true}
	c = ws.privateDNSForClient(foreign)
	if c.Hostname != "" || c.Ready || c.DoHURL != "" {
		t.Fatalf("cross-reseller contract = %+v", c)
	}
	// Stale heartbeat: reported running is no longer believed.
	gw.LastHeartbeatAt = now - nodeOnlineWindowSeconds - 60
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	v = ws.viewGateway(&gw, now)
	if v.DotReady || v.DotCertStatus != "listener_down" {
		t.Fatalf("stale view ready=%v status=%q", v.DotReady, v.DotCertStatus)
	}
	c = ws.privateDNSForClient(client)
	if c.Hostname != "" || c.Ready || c.DoTReady || c.DoHURL != "" {
		t.Fatalf("stale buyer contract = %+v", c)
	}
	// Legacy mix: hostname == subscription subdomain is never
	// advertised as Private DNS.
	gw.LastHeartbeatAt = now
	gw.TransportHostname = "shop.reseller.ir"
	gw.ACMEDomain = "shop.reseller.ir"
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	c = ws.privateDNSForClient(client)
	if c.Hostname != "" || c.Ready {
		t.Fatalf("legacy-mix contract = %+v", c)
	}
}

// Round 20 bug 8: master-domain family with dot boundary.
func TestRound20MasterDomainFamily(t *testing.T) {
	master := map[string]bool{"panel.ir.com": true}
	for host, want := range map[string]bool{
		"panel.ir.com":         true,
		"dot.panel.ir.com":     true,
		"ir.com":               true,
		"notpanel.ir.com":      false,
		"panel.ir.com.evil.ir": false,
		"other.ir.org":         false,
	} {
		if got := isMasterDomainHost(master, host); got != want {
			t.Errorf("isMasterDomainHost(%q) = %v, want %v", host, got, want)
		}
	}
}

// Round 20 bug 7: GuidePrimary arbitrary IP never advertised.
func TestRound20GuidePrimaryProvenOnly(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	g := &database.Gateway{ID: "gw", Enabled: true,
		ApprovalStatus: database.GatewayApproved,
		ServerIP:       "203.0.113.10", GuidePrimary: "198.51.100.99",
		GuidePublicIP: "198.51.100.98"}
	primary, secondary := gatewayDNSPair(g)
	if primary != "203.0.113.10" || secondary != "" {
		t.Fatalf("pair = %s/%s", primary, secondary)
	}
	ws.sanitizeGuideDNS(g)
	if g.GuidePrimary != "203.0.113.10" || g.GuidePublicIP != "203.0.113.10" ||
		g.GuideSecondary == "198.51.100.99" {
		t.Fatalf("sanitized = %+v", g)
	}
}

// Round 20 bug 12: heartbeat strings and RecentQueries capped.
func TestRound20HeartbeatStringCaps(t *testing.T) {
	long := strings.Repeat("x", 100000)
	rep := &nodeReport{Name: long, Version: long, PublicKey: long}
	rep.Health.LastError = long
	rep.Transports.Error = long
	rep.Ports = map[string]int{}
	for i := 0; i < 100; i++ {
		rep.Ports[fmt.Sprintf("%s-%d", long, i)] = i
	}
	for i := 0; i < 200; i++ {
		row := map[string]any{"domain": long, "nested": map[string]any{"a": 1}}
		for j := 0; j < 40; j++ {
			row[fmt.Sprintf("f%d", j)] = long
		}
		rep.RecentQueries = append(rep.RecentQueries, row)
	}
	sanitizeNodeReport(rep)
	if len(rep.Name) > nodeReportStringCap || len(rep.PublicKey) > 512 ||
		len(rep.Health.LastError) > nodeReportErrorCap || len(rep.Ports) > 16 {
		t.Fatalf("caps: name=%d key=%d err=%d ports=%d",
			len(rep.Name), len(rep.PublicKey), len(rep.Health.LastError), len(rep.Ports))
	}
	raw, err := json.Marshal(rep.RecentQueries)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.RecentQueries) > nodeReportRecentQueryCap ||
		len(raw) > nodeReportRecentBytesCap {
		t.Fatalf("recent rows=%d bytes=%d", len(rep.RecentQueries), len(raw))
	}
	for _, row := range rep.RecentQueries {
		if len(row) > nodeReportRecentFieldsCap {
			t.Fatalf("row fields = %d", len(row))
		}
		if _, nested := row["nested"]; nested {
			t.Fatal("nested value stored")
		}
	}
}

// Round 20 bug 3: PATCH expiry extend / re-enable need reauth;
// shortening / disabling do not.
func TestRound20APIKeyPatchReauth(t *testing.T) {
	ws, h, tok, cleanup := authedServer(t)
	defer cleanup()
	ws.SetAuthSettings(&database.AuthSettings{})
	pw := `"current_password":"` + testAdminPassword + `"`
	expires := time.Now().Unix() + 86400
	w := pubReq(t, h, "POST", "/api/v1/api-keys",
		fmt.Sprintf(`{"name":"bot","scopes":["read"],"expires_at":%d}`, expires),
		pubMasterKey, nil)
	if w.Code != http.StatusCreated {
		t.Fatalf("create key = %d %s", w.Code, w.Body.String())
	}
	keyID := ws.db.LoadPublicAPIState().Keys[0].ID
	// Extend expiry without reauth: refused, unchanged.
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		fmt.Sprintf(`{"expires_at":%d}`, expires+86400), tok, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("extend without reauth = %d %s", w.Code, w.Body.String())
	}
	if got := ws.db.LoadPublicAPIState().Keys[0].ExpiresAt; got != expires {
		t.Fatalf("expiry moved without reauth: %d", got)
	}
	// Clear to unlimited without reauth: refused.
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		`{"expires_at":0}`, tok, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unlimited without reauth = %d", w.Code)
	}
	// Shorten: no reauth needed.
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		fmt.Sprintf(`{"expires_at":%d}`, expires-3600), tok, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("shorten = %d %s", w.Code, w.Body.String())
	}
	// Extend with reauth: ok.
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		fmt.Sprintf(`{"expires_at":%d,%s}`, expires+86400, pw), tok, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("extend with reauth = %d %s", w.Code, w.Body.String())
	}
	// Disable free, re-enable gated.
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		`{"enabled":false}`, tok, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("disable = %d %s", w.Code, w.Body.String())
	}
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		`{"enabled":true}`, tok, nil)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("re-enable without reauth = %d", w.Code)
	}
	if !ws.db.LoadPublicAPIState().Keys[0].Disabled {
		t.Fatal("key re-enabled without reauth")
	}
	w = pubReq(t, h, "PATCH", "/api/v1/api-keys/"+keyID,
		`{"enabled":true,`+pw+`}`, tok, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("re-enable with reauth = %d %s", w.Code, w.Body.String())
	}
}

// Round 20 bug 16: AtlasPay total below amount / missing /
// negative is refused at create.
func TestRound20AtlasPayTotalBelowAmount(t *testing.T) {
	for name, total := range map[string]string{
		"below":    `,"totalAmountToman":100000`,
		"negative": `,"totalAmountToman":-5`,
		"missing":  ``,
		"zero":     `,"totalAmountToman":0`,
	} {
		total := total
		newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
			jsonReply(w, `{"customerStartLink":"https://t.me/atlaspay_bot?start=1","orderId":"ao1"`+total+`}`)
		})
		def, cfg := gwTestCfg("atlaspay", map[string]string{"api_key": "key1"})
		_, _, _, err := gatewayCreate(context.Background(), def, cfg, 150000, "ord1",
			"https://panel.ir.org/callback")
		if err == nil {
			t.Errorf("%s total accepted", name)
		}
	}
}

// Round 20 heartbeat load: concurrent heartbeats for many
// gateways complete well inside the node client timeout, and
// every report lands (no lock convoy / false timeout).
func TestRound20HeartbeatLoad(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	const gateways = 24
	var wg sync.WaitGroup
	errs := make(chan error, gateways*4)
	start := time.Now()
	for i := 0; i < gateways; i++ {
		id := fmt.Sprintf("gw-load-%d", i)
		gw := database.Gateway{ID: id, Name: id, Enabled: true,
			ApprovalStatus: database.GatewayApproved,
			ServerIP:       "203.0.113.10", ConfigVersion: 1,
			CreatedAt: now, UpdatedAt: now}
		if err := db.SaveGateway(gw); err != nil {
			t.Fatal(err)
		}
		wg.Add(1)
		go func(gw database.Gateway) {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				rep := &nodeReport{State: "serving"}
				rep.Health.State = "serving"
				rep.Transports.Hostname = "dot.ir.com"
				rep.Transports.DoTRunning = true
				rep.Transports.Available = true
				rep.Transports.CertExpiry = now + 86400
				g := gw
				if err := ws.recordGatewayReport(&g, rep, now+int64(j)); err != nil {
					errs <- err
				}
			}
		}(gw)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("heartbeat load took %v", elapsed)
	}
	stored, _ := db.GetGateway("gw-load-0")
	if stored.TransportHostname != "dot.ir.com" || !stored.DoTRunning {
		t.Fatalf("stored report = %+v", stored)
	}
}

// Round 20 bug 15: a refused walletMove (overflow) keeps the
// order pending/admin-review, never approved/refunded.
func TestRound20WalletMoveRefusedStaysPending(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	rt := &salesBotRuntime{ws: ws, ctx: context.Background(), now: now,
		state: &salesBotState{
			Users: map[string]*salesBotUser{
				"7": {ID: 7, WalletBalance: (1 << 63) - 10},
			},
			Orders: map[string]*salesBotOrder{},
		}}
	topup := &salesBotOrder{ID: "top1", Kind: "topup", Status: "awaiting_payment",
		TelegramUserID: 7, Price: 100, Paid: true}
	rt.state.Orders[topup.ID] = topup
	if err := rt.settlePaidOrder(topup); err == nil {
		t.Fatal("settlePaidOrder approved an uncredited topup")
	}
	if topup.Status != "pending" || !topup.MoneyPending {
		t.Fatalf("topup after refused credit = %+v", topup)
	}
	// Refund of a paid order: external share refused too.
	order := &salesBotOrder{ID: "ord1", Kind: "plan", Status: "approved",
		TelegramUserID: 7, Price: 100, Paid: true}
	rt.state.Orders[order.ID] = order
	if got := rt.refundPaidOrder(order); got != 0 {
		t.Fatalf("refund total = %d, want 0", got)
	}
	if !order.Paid || order.ExternalRefunded || !order.MoneyPending {
		t.Fatalf("order after refused refund = %+v", order)
	}
	// Wallet share release refused: flag stays unset, order kept.
	share := &salesBotOrder{ID: "ord2", Kind: "plan", Status: "awaiting_payment",
		TelegramUserID: 7, Price: 100, WalletUsed: 50}
	rt.state.Orders[share.ID] = share
	rt.discardOrderAfterFailedStart(share)
	if share.WalletRefunded || !share.MoneyPending || share.Status != "pending" {
		t.Fatalf("share order = %+v", share)
	}
	if _, kept := rt.state.Orders[share.ID]; !kept {
		t.Fatal("order deleted with wallet share still debited")
	}
}

// Round 20 bug 5: adoption is a fresh mutation with the manual
// baseline landing atomically (pre-assignment usage baselined).
func TestRound20AdoptResellerBotClientBaseline(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := database.Reseller{ID: "r1", Username: "r1", Enabled: true,
		NodeMode: database.NodeModeOwn, CreatedAt: now, UpdatedAt: now}
	if err := db.SaveReseller(r); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveResellerWallet(database.ResellerWallet{
		ResellerID: "r1", BillingMode: database.BillingManual,
		LastBilledAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	client := database.Client{ID: "c1", Name: "buyer", Enabled: true,
		Note: "tg-trial:r1:123", TrafficUsedBytes: 5 << 30,
		CreatedAt: time.Now()}
	if err := db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	if !ws.adoptResellerBotClient(&r, "c1", true, now) {
		t.Fatal("adoption refused")
	}
	got, err := db.GetClientRaw("c1")
	if err != nil || got.OwnerResellerID != "r1" {
		t.Fatalf("adopted client = %+v err=%v", got, err)
	}
	wallet, err := db.GetResellerWallet("r1")
	if err != nil {
		t.Fatal(err)
	}
	if wallet.ManualTrafficSeen["c1"] != int64(5<<30) {
		t.Fatalf("baseline = %d, want pre-assignment total", wallet.ManualTrafficSeen["c1"])
	}
	// Another reseller's trial marker is not adoptable here.
	foreign := database.Client{ID: "c2", Name: "foreign", Enabled: true,
		Note: "tg-trial:other:123", CreatedAt: time.Now()}
	if err := db.SaveClient(foreign); err != nil {
		t.Fatal(err)
	}
	if ws.adoptResellerBotClient(&r, "c2", true, now) {
		t.Fatal("foreign trial adopted")
	}
}

// Round 20 bug 6: periodic sweep commits healthy wallets despite
// one broken wallet; price-change settle stays all-or-nothing.
func TestRound20BillingSweepPartialVsAllOrNothing(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	// Corrupt PAYG settings: PAYG billing refuses loudly, manual
	// billing is unaffected — one broken wallet, one healthy.
	if err := db.SetSetting(paygSettingsKey, "corrupt"); err != nil {
		t.Fatal(err)
	}
	for _, r := range []database.Reseller{
		{ID: "healthy", Username: "healthy", Enabled: true,
			NodeMode: database.NodeModeOwn, CreatedAt: now, UpdatedAt: now},
		{ID: "broken", Username: "broken", Enabled: true,
			NodeMode: database.NodeModeOwn, CreatedAt: now, UpdatedAt: now},
	} {
		if err := db.SaveReseller(r); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SaveResellerWallet(database.ResellerWallet{
		ResellerID: "healthy", BillingMode: database.BillingManual,
		LastBilledAt: now - 3600,
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveResellerWallet(database.ResellerWallet{
		ResellerID: "broken", BillingMode: database.BillingPayg,
		BalanceMicro: 1000000, LastBilledAt: now - 3600,
	}); err != nil {
		t.Fatal(err)
	}
	// All-or-nothing first: healthy clock must NOT advance.
	if _, err := ws.billAllResellerWalletsErr(now); err == nil {
		t.Fatal("all-or-nothing settle hid the broken wallet")
	}
	wallet, _ := db.GetResellerWallet("healthy")
	if wallet.LastBilledAt != now-3600 {
		t.Fatalf("all-or-nothing committed healthy wallet: %d", wallet.LastBilledAt)
	}
	// Periodic sweep: healthy commits, broken reported.
	n, err := ws.billAllResellerWalletsMode(now, false)
	if err == nil {
		t.Fatal("partial sweep hid the broken wallet")
	}
	if n < 1 {
		t.Fatalf("partial sweep billed %d wallets", n)
	}
	wallet, _ = db.GetResellerWallet("healthy")
	if wallet.LastBilledAt != now {
		t.Fatalf("healthy wallet not committed: LastBilledAt=%d", wallet.LastBilledAt)
	}
}

// Round 20 bug 13: an expired provisional is not re-delivered
// through the used join code.
func TestRound20ExpiredProvisionalNotRedelivered(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	pub := ws.BuildHandler()
	admin := mtAdminToken(t, h)
	w := mtReq(t, h, http.MethodPost, "/api/nodes/gateways", `{"name":"n1"}`, admin)
	if w.Code != http.StatusOK {
		t.Fatalf("create gateway: %d %s", w.Code, w.Body.String())
	}
	var created map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	joinCode, _ := created["join_code"].(string)
	join := func() *httptest.ResponseRecorder {
		body := fmt.Sprintf(`{"join_code":%q,"instance_id":"inst-r20","public_key":%q}`,
			joinCode, hex.EncodeToString(mtNodePub))
		req := httptest.NewRequest(http.MethodPost, "/api/node/join", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		ts := time.Now().Unix()
		sum := sha256.Sum256([]byte(body))
		msg := fmt.Sprintf("%d.%s.%s", ts, "/api/node/join", hex.EncodeToString(sum[:]))
		req.Header.Set("X-Node-Timestamp", fmt.Sprint(ts))
		req.Header.Set("X-Node-Public-Key", hex.EncodeToString(mtNodePub))
		req.Header.Set("X-Node-Signature", hex.EncodeToString(ed25519.Sign(mtNodePriv, []byte(msg))))
		rec := httptest.NewRecorder()
		pub.ServeHTTP(rec, req)
		return rec
	}
	w = join()
	if w.Code != http.StatusOK {
		t.Fatalf("join: %d %s", w.Code, w.Body.String())
	}
	prov, _ := decodeBody(t, w)["credential"].(string)
	if prov == "" {
		t.Fatal("no provisional credential")
	}
	// Expire the provisional, then retry with the used code and
	// the right key: the credential must not come back.
	gateways, _ := db.ListGateways()
	gw := gateways[0]
	gw.ProvisionalExpiresAt = time.Now().Unix() - 60
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	w = join()
	if w.Code == http.StatusOK || strings.Contains(w.Body.String(), prov) {
		t.Fatalf("expired provisional re-delivered: %d %s", w.Code, w.Body.String())
	}
}

// Round 20 bug 4: saveState failure after invoice creation
// returns a retryable error and NO pay URL.
func TestRound20StartOnlinePaymentSaveFailure(t *testing.T) {
	h := newShopHarness(t)
	h.enableZarinpal()
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, map[string]any{"data": map[string]any{"authority": "A-R20"}}, nil
	})
	rt := r7Runtime(h)
	order := &salesBotOrder{ID: "ord-r20", Kind: "plan", Status: "pending",
		TelegramUserID: 222, Price: 150000}
	rt.state.Orders[order.ID] = order
	// Break persistence: the invoice reference cannot be saved.
	if err := h.ws.db.Close(); err != nil {
		t.Fatal(err)
	}
	payURL, _, err := rt.startOnlinePayment(order, "zarinpal")
	if payURL != "" {
		t.Fatalf("pay URL handed out despite save failure: %q", payURL)
	}
	var ce *checkoutError
	if err == nil || !errors.As(err, &ce) || ce.code != "save_failed_retry" {
		t.Fatalf("err = %v, want save_failed_retry", err)
	}
	if text := checkoutErrText("fa", "save_failed_retry"); !strings.Contains(text, "دوباره تلاش") {
		t.Fatalf("retry text = %q", text)
	}
}

// Round 20 bug 11 (reseller edit): lowering max_clients trims
// AllowedIPs to the newest entries.
func TestRound20ResellerEditLowersCapTrims(t *testing.T) {
	ws, h, _, cleanup := authedServer(t)
	defer cleanup()
	seedGatewayNode(t, ws, "gw-a", "node-a")
	reseller := mtCreateReseller(t, ws, "trim-owner", database.NodeModeMaster, database.BillingLegacy, 0)
	reseller.AllowedNodeIDs = []string{"node-a"}
	reseller.TrafficCapBytes = 10 * 1024 * 1024 * 1024
	if err := ws.db.SaveReseller(*reseller); err != nil {
		t.Fatal(err)
	}
	client := mtClient(t, ws, reseller.ID, "node-a", true)
	client.MaxClients = 3
	client.TrafficLimitGB = 5
	client.AllowedIPs = []string{"10.0.0.1", "10.0.0.2", "10.0.0.3"}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	ws.clients.Reload()
	rtok := mtResellerToken(t, h, "trim-owner")
	w := mtReq(t, h, http.MethodPut, "/api/reseller/clients/"+client.ID, `{"max_clients":2}`, rtok)
	if w.Code != http.StatusOK {
		t.Fatalf("edit = %d %s", w.Code, w.Body.String())
	}
	raw, _ := ws.db.GetClientRaw(client.ID)
	if raw.MaxClients != 2 || len(raw.AllowedIPs) != 2 ||
		raw.AllowedIPs[0] != "10.0.0.2" || raw.AllowedIPs[1] != "10.0.0.3" {
		t.Fatalf("after trim max=%d ips=%v", raw.MaxClients, raw.AllowedIPs)
	}
}
