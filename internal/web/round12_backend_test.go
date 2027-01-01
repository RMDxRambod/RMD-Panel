package web

import (
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 12 bug 1: NOWPayments "sending" and thin partially_paid /
// missing-price IPNs must not settle (host parity).
func TestRound12NowpaymentsStrict(t *testing.T) {
	def, cfg := gwTestCfg("nowpayments", map[string]string{
		"api_key": "key1", "ipn_secret": "ipn", "toman_per_usd": "50000"})
	verify := func(params map[string]any) (bool, string) {
		canonical := pyCanonicalJSON(params)
		headers := http.Header{"X-Nowpayments-Sig": {
			gwHMACHex(sha512.New, "ipn", []byte(canonical))}}
		return gwTestVerify(def, cfg, "4242", params, nil, headers, "")
	}
	base := func() map[string]any {
		return map[string]any{
			"invoice_id": "4242", "order_id": "ord1",
			"payment_id": json.Number("777"), "payment_status": "finished",
			"price_amount": json.Number("3"), "price_currency": "usd",
			"actually_paid": json.Number("0.5"), "pay_amount": json.Number("0.5"),
		}
	}
	if ok, tx := verify(base()); !ok || tx != "nowpayments:777" {
		t.Fatalf("finished full IPN = %v %q", ok, tx)
	}
	for name, mutate := range map[string]func(map[string]any){
		"sending": func(p map[string]any) { p["payment_status"] = "sending" },
		"partially no amt": func(p map[string]any) {
			p["payment_status"] = "partially_paid"
			delete(p, "actually_paid")
			delete(p, "pay_amount")
		},
		"partially short": func(p map[string]any) {
			p["payment_status"] = "partially_paid"
			p["actually_paid"] = json.Number("0.4")
		},
		"no price":    func(p map[string]any) { delete(p, "price_amount") },
		"no actually": func(p map[string]any) { delete(p, "actually_paid") },
		"zero pay":    func(p map[string]any) { p["pay_amount"] = json.Number("0") },
		"bad ccy":     func(p map[string]any) { p["price_currency"] = "eur" },
	} {
		p := base()
		mutate(p)
		if ok, _ := verify(p); ok {
			t.Errorf("nowpayments %s settled", name)
		}
	}
	p := base()
	p["payment_status"] = "partially_paid"
	if ok, _ := verify(p); !ok {
		t.Error("partially_paid covering pay_amount rejected")
	}
}

// Round 12 bug 2: Rialit token only from the stored ref; the
// inquiry must echo token and order_id.
func TestRound12RialitStrict(t *testing.T) {
	status := `{"status":"paid","token":"tok1","order_id":"ord1","amount":150000,"reference":"ref9"}`
	newFakeGatewayServer(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		jsonReply(w, status)
	})
	def, cfg := gwTestCfg("rialit", map[string]string{"api_key": "key1"})
	params := paramsFromJSON(t, `{"type":"payment.paid","data":{"id":"tok1","order_id":"ord1"}}`)
	if ok, tx := gwTestVerify(def, cfg, "tok1", params, nil, nil, ""); !ok || tx != "rialit:ref9" {
		t.Fatalf("rialit verify = %v %q", ok, tx)
	}
	// No stored ref: a callback-supplied token must not settle.
	if ok, _ := gwTestVerify(def, cfg, "", params, nil, nil, ""); ok {
		t.Error("rialit settled from callback token with no stored ref")
	}
	for name, body := range map[string]string{
		"no order_id": `{"status":"paid","token":"tok1","amount":150000}`,
		"no token":    `{"status":"paid","order_id":"ord1","amount":150000}`,
		"wrong order": `{"status":"paid","token":"tok1","order_id":"ordX","amount":150000}`,
	} {
		status = body
		if ok, _ := gwTestVerify(def, cfg, "tok1", params, nil, nil, ""); ok {
			t.Errorf("rialit %s settled", name)
		}
	}
}

// Round 12 bug 6: Zarinpal authority only from the stored ref,
// Status=OK required, error code rejects.
func TestRound12ZarinpalStrict(t *testing.T) {
	reply := map[string]any{"data": map[string]any{
		"message": "Verified", "ref_id": float64(98765), "code": float64(100)}}
	fakeGatewayDo(t, func(req salesGatewayRequest) (int, map[string]any, error) {
		return 200, reply, nil
	})
	def, cfg := gwTestCfg("zarinpal", map[string]string{"merchant_id": "m-1"})
	verify := func(params map[string]any) (bool, string) {
		return gwTestVerify(def, cfg, "A0001", params, nil, nil, "")
	}
	if ok, tx := verify(map[string]any{"Authority": "A0001", "Status": "OK"}); !ok || tx != "zarinpal:98765" {
		t.Fatalf("zarinpal verify = %v %q", ok, tx)
	}
	for name, params := range map[string]map[string]any{
		"no Status":     {"Authority": "A0001"},
		"Status NOK":    {"Authority": "A0001", "Status": "NOK"},
		"wrong auth":    {"Authority": "WRONG", "Status": "OK"},
		"callback only": {"Authority": "A9999", "Status": "OK"},
	} {
		if ok, _ := verify(params); ok {
			t.Errorf("zarinpal %s settled", name)
		}
	}
	// No stored ref at all.
	if ok, _ := gwTestVerify(def, cfg, "",
		map[string]any{"Authority": "A0001", "Status": "OK"}, nil, nil, ""); ok {
		t.Error("zarinpal settled with no stored authority")
	}
	reply = map[string]any{"data": map[string]any{
		"message": "Verified", "ref_id": float64(98765), "code": float64(-9)}}
	if ok, _ := verify(map[string]any{"Authority": "A0001", "Status": "OK"}); ok {
		t.Error("zarinpal settled with error code")
	}
}

// Round 12 bug 5: CGNAT/reserved/special ranges are not global.
func TestRound12IsGlobalIP(t *testing.T) {
	for _, s := range []string{
		"100.64.0.1", "100.127.255.254", "192.0.0.1", "192.0.2.1",
		"198.18.0.1", "198.51.100.1", "203.0.113.1", "240.0.0.1",
		"255.255.255.255", "0.1.2.3", "169.254.1.1", "10.0.0.1",
		"172.16.0.1", "192.168.1.1", "127.0.0.1", "224.0.0.1",
		"192.31.196.1", "192.52.193.1", "192.88.99.1", "192.175.48.1",
		"::1", "::", "fe80::1", "fc00::1", "fd00::1", "ff02::1",
		"2001:db8::1", "64:ff9b::a00:1", "64:ff9b:1::1", "100::1",
		"2001::1", "2002:0a00:0001::1", "2001:20::1", "5f00::1",
		"::ffff:100.64.0.1", "::ffff:10.0.0.1",
	} {
		if isGlobalIP(net.ParseIP(s)) {
			t.Errorf("isGlobalIP(%s) = true, want false", s)
		}
	}
	for _, s := range []string{
		"8.8.8.8", "1.1.1.1", "203.0.114.1", "100.63.255.1",
		"100.128.0.1", "2606:4700:4700::1111", "2001:4860:4860::8888",
	} {
		if !isGlobalIP(net.ParseIP(s)) {
			t.Errorf("isGlobalIP(%s) = false, want true", s)
		}
	}
	if isGlobalIP(nil) {
		t.Error("isGlobalIP(nil) = true")
	}
}

// Round 12 bug 7: tx uniqueness is per gateway; legacy unprefixed
// records still match their prefixed repeat on the same gateway.
func TestRound12GatewayTxPerMethod(t *testing.T) {
	rt := &salesBotRuntime{state: &salesBotState{Orders: map[string]*salesBotOrder{
		"a": {ID: "a", GatewayID: "zarinpal", GatewayTxID: "zarinpal:123"},
		"b": {ID: "b", GatewayID: "rialit", GatewayTxID: "456"},
	}}}
	// Same raw id, different gateway: no conflict.
	other := &salesBotOrder{ID: "c", GatewayID: "rialit"}
	if err := rt.gatewayTxConflict(other, "rialit:123"); err != nil {
		t.Errorf("cross-gateway tx blocked: %v", err)
	}
	// Same gateway, same tx: conflict.
	same := &salesBotOrder{ID: "d", GatewayID: "zarinpal"}
	if err := rt.gatewayTxConflict(same, "zarinpal:123"); err == nil {
		t.Error("same-gateway tx reuse allowed")
	}
	// Legacy unprefixed on rialit vs prefixed repeat: conflict.
	legacy := &salesBotOrder{ID: "e", GatewayID: "rialit"}
	if err := rt.gatewayTxConflict(legacy, "rialit:456"); err == nil {
		t.Error("legacy tx reuse allowed")
	}
	// Own order, legacy stored, prefixed repeat: fine.
	own := rt.state.Orders["b"]
	if err := rt.gatewayTxConflict(own, "rialit:456"); err != nil {
		t.Errorf("own legacy tx repeat blocked: %v", err)
	}
}

// Round 12 bugs 3+9: mutate/delete primitives never resurrect a
// deleted row, preserve a concurrent disable, and end the billing
// segment atomically with the delete.
func TestRound12MutateAndAtomicDelete(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	node := database.LogicalNode{ID: "n12", GatewayID: "gw12", TenantID: "t12",
		Name: "n", Enabled: false, Plan: "gaming", CreatedAt: now, UpdatedAt: now}
	if err := ws.db.SaveLogicalNode(node); err != nil {
		t.Fatal(err)
	}
	// Usage mutate on the fresh row keeps Enabled=false.
	found, err := ws.db.MutateLogicalNode("n12", func(fresh *database.LogicalNode) bool {
		fresh.UsageBytes = 99
		return true
	})
	if err != nil || !found {
		t.Fatalf("mutate node = %v %v", found, err)
	}
	got, _ := ws.db.GetLogicalNode("n12")
	if got.Enabled || got.UsageBytes != 99 {
		t.Fatalf("node after usage mutate = %+v", got)
	}
	// Deleted node stays deleted.
	if err := ws.db.DeleteLogicalNode("n12"); err != nil {
		t.Fatal(err)
	}
	found, err = ws.db.MutateLogicalNode("n12", func(fresh *database.LogicalNode) bool {
		fresh.UsageBytes = 100
		return true
	})
	if err != nil || found {
		t.Fatalf("mutate deleted node = %v %v", found, err)
	}
	if _, err := ws.db.GetLogicalNode("n12"); err == nil {
		t.Fatal("deleted node resurrected")
	}

	client := database.Client{ID: "c12", Name: "u", Token: "tok12",
		Enabled: false, CreatedAt: time.Unix(now-60, 0)}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.MutateClients([]string{"c12"}, func(fresh *database.Client) bool {
		fresh.TrafficUsedBytes = 7
		return true
	}); err != nil {
		t.Fatal(err)
	}
	raw, _ := ws.db.GetClientRaw("c12")
	if raw.Enabled || raw.TrafficUsedBytes != 7 {
		t.Fatalf("client after usage mutate = %+v", raw)
	}
	if err := ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: "c12", ResellerID: "r12", StartedAt: now - 3600}); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.DeleteClientsAndEndBilling([]string{"c12"}, now, true); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.db.GetClientRaw("c12"); err == nil {
		t.Fatal("client not deleted")
	}
	seg, err := ws.db.GetResellerUserBilling("c12")
	if err != nil || seg.EndedAt != now {
		t.Fatalf("segment = %+v %v, want ended at %d", seg, err, now)
	}
	// Mutate after delete does not resurrect.
	if err := ws.db.MutateClients([]string{"c12"}, func(fresh *database.Client) bool {
		fresh.TrafficUsedBytes = 8
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := ws.db.GetClientRaw("c12"); err == nil {
		t.Fatal("deleted client resurrected by mutate")
	}
	// requireAll on a missing client fails and ends nothing new.
	if err := ws.db.DeleteClientsAndEndBilling([]string{"nope12"}, now, true); err == nil {
		t.Fatal("requireAll delete of missing client succeeded")
	}
}

// Round 12 bug 4: a NodeID "" user follows the default node's
// switch for the per-user fee.
func TestRound12PaygEmptyNodeDefaultDisabled(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "payg-empty-node", database.NodeModeMaster, database.BillingPayg, 0)
	r.AllowedNodeIDs = []string{database.DefaultInternalNodeID}
	if err := ws.db.SaveReseller(*r); err != nil {
		t.Fatal(err)
	}
	client := database.Client{ID: "empty-node-user", Name: "u", Token: "tok-empty",
		Enabled: true, OwnerResellerID: r.ID, NodeID: "",
		CreatedAt: time.Unix(now-3600, 0)}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: client.ID, ResellerID: r.ID, StartedAt: now - 3600}); err != nil {
		t.Fatal(err)
	}
	segments := func() int {
		segs, err := ws.activeUserSegments(r.ID, now-3600, now)
		if err != nil {
			t.Fatal(err)
		}
		return len(segs)
	}
	// No default node record yet: own engine accrues.
	if got := segments(); got != 1 {
		t.Fatalf("no default record segments = %d, want 1", got)
	}
	gw := database.Gateway{ID: database.DefaultInternalGatewayID, Name: "d",
		Enabled: false, IsInternal: true,
		ApprovalStatus: database.GatewayApproved, CreatedAt: now, UpdatedAt: now}
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	node := database.LogicalNode{ID: database.DefaultInternalNodeID,
		GatewayID: gw.ID, TenantID: "default", Name: "d", Enabled: false,
		IsInternal: true, Plan: "gaming", CreatedAt: now, UpdatedAt: now}
	if err := ws.db.SaveLogicalNode(node); err != nil {
		t.Fatal(err)
	}
	if got := segments(); got != 0 {
		t.Fatalf("default node disabled segments = %d, want 0", got)
	}
	node.Enabled = true
	gw.Enabled = true
	if err := ws.db.SaveLogicalNode(node); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if got := segments(); got != 1 {
		t.Fatalf("default node enabled segments = %d, want 1", got)
	}
}

// Round 12 bugs 8+9: admin toggle settles PAYG before disabling,
// so the unbilled hour is charged under the old state.
func TestRound12AdminToggleSettlesFirst(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	r := mtCreateReseller(t, ws, "payg-toggle", database.NodeModeOwn, database.BillingPayg, 0)
	r19Node(t, ws, "gw-payg-toggle", r.ID, "n-payg-toggle")
	if _, _, err := ws.creditResellerWallet(r.ID, 1000, "test", "ord-toggle", now, ""); err != nil {
		t.Fatal(err)
	}
	client := database.Client{ID: "toggle-user", Name: "u", Token: "tok-toggle",
		Enabled: true, OwnerResellerID: r.ID, NodeID: "n-payg-toggle", CreatedAt: time.Unix(now-3600, 0)}
	if err := ws.db.SaveClient(client); err != nil {
		t.Fatal(err)
	}
	if err := ws.db.SaveResellerUserBilling(database.ResellerUserBilling{
		UserID: client.ID, ResellerID: r.ID, StartedAt: now - 3600}); err != nil {
		t.Fatal(err)
	}
	wallet, _ := ws.db.GetResellerWallet(r.ID)
	wallet.LastBilledAt = now - 3600
	if err := ws.db.SaveResellerWallet(*wallet); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/clients/toggle",
		strings.NewReader(`{"id":"toggle-user","enabled":false}`))
	w := httptest.NewRecorder()
	ws.handleClientsToggle(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("toggle = %d %s", w.Code, w.Body.String())
	}
	raw, _ := ws.db.GetClientRaw(client.ID)
	if raw.Enabled {
		t.Fatal("client still enabled after toggle")
	}
	wallet, _ = ws.db.GetResellerWallet(r.ID)
	charged := 1000*paygMicro - wallet.BalanceMicro
	if charged <= 130*paygMicro {
		t.Fatalf("charged %d micro, want fixed+user hour settled before disable", charged)
	}
	if wallet.LastBilledAt < now-5 {
		t.Fatalf("LastBilledAt = %d, want settled to ~now", wallet.LastBilledAt)
	}
}

// Round 12 bug 10: a stale drain cannot unregister or postpone a
// fresh broadcast registration.
func TestRound12BroadcastGeneration(t *testing.T) {
	ws := &WebServer{}
	ws.registerBroadcastScope("scope12")
	gen := ws.broadcastScopeGen("scope12")
	// Fresh registration lands mid-drain.
	ws.registerBroadcastScope("scope12")
	ws.unregisterBroadcastScopeGen("scope12", gen)
	ws.broadcastScopeDueAtGen("scope12", time.Now().Unix()+3600, gen)
	for i := 0; i < 6; i++ {
		ws.broadcastScopeEmptyProbeGen("scope12", time.Now().Unix(), gen)
	}
	ws.broadcastMu.Lock()
	registered := ws.broadcastScopes["scope12"]
	due := ws.broadcastNextDue["scope12"]
	ws.broadcastMu.Unlock()
	if !registered {
		t.Fatal("fresh registration unregistered by stale drain")
	}
	if due != 0 {
		t.Fatalf("fresh registration postponed to %d by stale drain", due)
	}
	// The current generation can still unregister.
	ws.unregisterBroadcastScopeGen("scope12", ws.broadcastScopeGen("scope12"))
	ws.broadcastMu.Lock()
	registered = ws.broadcastScopes["scope12"]
	ws.broadcastMu.Unlock()
	if registered {
		t.Fatal("current-generation unregister failed")
	}
}

// Round 12 bug 11: the HTTPS replacement listener caps headers
// like the main listener (431 on an oversized header block).
func TestRound12SwapHTTPSHeaderCap(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	certPath, keyPath := writeTestCertificatePair(t, "localhost")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	ws.panelMu.Lock()
	ws.panelAddr = addr
	ws.panelScheme = "http"
	ws.panelHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	ws.httpServer = &http.Server{Addr: addr, Handler: ws.panelHandler}
	ws.panelMu.Unlock()
	ws.swapPanelToHTTPS(certPath, keyPath)
	defer func() {
		if ws.httpServer != nil {
			_ = ws.httpServer.Close()
		}
	}()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test
	if err != nil {
		t.Fatalf("dial swapped HTTPS listener: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: localhost\r\nX-Flood: %s\r\n\r\n",
		strings.Repeat("a", 128<<10))
	buf := make([]byte, 128)
	n, _ := conn.Read(buf)
	if !strings.Contains(string(buf[:n]), "431") {
		t.Fatalf("oversized header answer = %q, want 431", buf[:n])
	}
}

// Round 12 bug 12: a colliding IP cannot spend (poison) another
// IP's public rate budget.
func TestRound12PublicRateCollisionPoisoning(t *testing.T) {
	// Find two IPs hashing to the same bucket under the keyed hash.
	seen := map[uint32]string{}
	var victim, attacker string
	for i := 0; i < 200000 && victim == ""; i++ {
		ip := fmt.Sprintf("198.51.%d.%d", i/256, i%256)
		h := salesPublicRateHash("callback|" + ip)
		if other, ok := seen[h&(salesPublicRateBuckets-1)]; ok {
			victim, attacker = other, ip
			break
		}
		seen[h&(salesPublicRateBuckets-1)] = ip
	}
	if victim == "" {
		t.Fatal("no colliding pair found")
	}
	now := int64(1798200000) // fixed window, unique to this test
	limit := salesPublicRateLimit("callback")
	for i := 0; i < limit+50; i++ {
		salesPublicRateAllow("callback", attacker, now)
	}
	if salesPublicRateAllow("callback", attacker, now) {
		t.Fatal("attacker over budget still allowed")
	}
	if !salesPublicRateAllow("callback", victim, now) {
		t.Fatal("victim blocked by colliding attacker's flood")
	}
}

// Round 12 bug 13: load baseline is the raw-bytes hash; an
// unchanged state is clean, a legacy record stays dirty once.
func TestRound12StateLoadRawHashDirty(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	// Round 80: seed the normalised card policy — a zero shop
	// is a legacy record ensure() rewrites (manual/30), so it
	// loads dirty once by design, like the legacy case below.
	st := &salesBotState{Users: map[string]*salesBotUser{
		"1": {ID: 1, Username: "u"},
	}, Shop: salesShopConfig{CardReviewMode: "manual", CardAutoMinutes: 30}}
	if err := ws.db.SetSetting(salesBotStateSettingKey, st); err != nil {
		t.Fatal(err)
	}
	loaded := ws.loadSalesBotState()
	if loaded.loadErr != nil {
		t.Fatal(loaded.loadErr)
	}
	raw, ok, err := ws.db.GetSettingRaw(salesBotStateSettingKey)
	if err != nil || !ok {
		t.Fatalf("raw = %v %v", ok, err)
	}
	sum := sha256.Sum256(raw)
	if loaded.savedHash != hex.EncodeToString(sum[:]) {
		t.Fatal("savedHash is not the raw-bytes hash")
	}
	if salesBotStateDirty(loaded, salesBotStateSettingKey) {
		t.Fatal("unchanged loaded state is dirty")
	}
	loaded.Users["2"] = &salesBotUser{ID: 2}
	if !salesBotStateDirty(loaded, salesBotStateSettingKey) {
		t.Fatal("mutated state is clean")
	}
	// Legacy record with a dropped field: dirty, so the migration
	// persists on the next save.
	if err := ws.db.SetSettingRaw(salesBotStateSettingKey,
		json.RawMessage(`{"users":{},"legacy_field":1}`)); err != nil {
		t.Fatal(err)
	}
	legacy := ws.loadSalesBotState()
	if !salesBotStateDirty(legacy, salesBotStateSettingKey) {
		t.Fatal("legacy record loaded clean; migration would never persist")
	}
}
