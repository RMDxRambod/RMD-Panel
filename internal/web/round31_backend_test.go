package web

// Round 31 regressions (server panel bot/mini-app/portal):
//   - mini-app order result with a nil order: clean error, no panic;
//   - reseller portal sub link: no master-domain leak;
//   - gift/commission walletMove refusal: no false success;
//   - manual reseller IP: documentation/reserved/broadcast,
//     public resolver and own node/panel addresses refused;
//   - reseller wallet view: no upstream panel_products;
//   - single-DNS delivery: secondary always empty.

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

func TestRound31MiniAppOrderResultNilOrder(t *testing.T) {
	rt := &salesBotRuntime{}
	for _, err := range []error{nil, errors.New("boom"), &checkoutError{"wallet_low"}} {
		var status int
		var payload map[string]any
		rt.miniAppOrderResult(func(code int, body map[string]any) {
			status, payload = code, body
		}, "fa", nil, "", "", err)
		if status != 200 || payload["ok"] != false || payload["message"] == "" {
			t.Fatalf("err=%v: status=%d payload=%v, want clean failure", err, status, payload)
		}
	}
}

func TestRound31ResellerPortalSubLinkNoMasterLeak(t *testing.T) {
	if strings.Contains(resellerPortalPage, "location.origin)+'/sub/'") {
		t.Fatal("reseller portal sub link still falls back to location.origin (master domain)")
	}
	if !strings.Contains(resellerPortalPage, "noSubDomain") {
		t.Fatal("reseller portal lost the empty-link hint")
	}
}

func TestRound31GiftAndCommissionWalletRefusal(t *testing.T) {
	h := newShopHarness(t)
	h.seed(func(st *salesBotState) {
		st.Shop.ReferralPercent = 10
		st.Coupons["GIFT31"] = &salesCoupon{
			Code: "GIFT31", Kind: "gift", Value: 1000, Enabled: true, MaxUses: 5,
		}
		st.Users["111"] = &salesBotUser{ID: 111, WalletBalance: math.MaxInt64 - 10}
		st.Users["222"] = &salesBotUser{ID: 222, ReferrerID: 111}
	})
	rt := h.ws.newSalesBotRuntime(context.Background(), h.ws.loadSalesBot())

	// Gift credit would overflow: refused, code not consumed.
	amount, reason := rt.redeemGift(rt.state.Users["111"], "GIFT31")
	if amount != 0 || reason != "wallet_failed" {
		t.Fatalf("redeemGift = %d/%q, want 0/wallet_failed", amount, reason)
	}
	if c := rt.state.Coupons["GIFT31"]; c.UsedCount != 0 || len(c.UsedBy) != 0 {
		t.Fatalf("gift consumed on refused credit: %+v", c)
	}
	if got := rt.state.Users["111"].WalletBalance; got != math.MaxInt64-10 {
		t.Fatalf("balance moved on refused gift: %d", got)
	}

	// Commission credit would overflow: not marked credited.
	order := &salesBotOrder{ID: "r31-order", Kind: "new",
		TelegramUserID: 222, Price: 100000, Status: "approved"}
	rt.applyReferralCommission(order)
	if order.CommissionCredited || order.CommissionAmount != 0 {
		t.Fatalf("commission marked credited on refused move: %+v", order)
	}
}

func TestRound31ManualClientIPRefusals(t *testing.T) {
	for _, tc := range []struct {
		ip   string
		want error
	}{
		{"192.0.2.10", errReservedClientIP},
		{"198.51.100.10", errReservedClientIP},
		{"203.0.113.10", errReservedClientIP},
		{"2001:db8::1", errReservedClientIP},
		{"240.0.0.1", errReservedClientIP},
		{"255.255.255.255", errReservedClientIP},
		{"0.0.0.1", errReservedClientIP},
		{"8.8.8.8", errResolverClientIP},
		{"1.1.1.1", errResolverClientIP},
		{"9.9.9.9", errResolverClientIP},
		{"192.168.1.5", errPrivateClientIP},
	} {
		if _, err := normalizeClientIPs([]string{tc.ip}, 2); !errors.Is(err, tc.want) {
			t.Errorf("normalize %s err = %v, want %v", tc.ip, err, tc.want)
		}
	}
	if ips, err := normalizeClientIPs([]string{"45.33.10.9"}, 2); err != nil || len(ips) != 1 {
		t.Fatalf("real buyer IP refused: %v %v", ips, err)
	}

	// Own node/panel addresses.
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.settings.PublicIP = "45.33.20.1"
	gw := database.Gateway{ID: "gw-r31", Name: "n", Enabled: true,
		ApprovalStatus: database.GatewayApproved,
		ServerIP:       "45.33.20.2", LastReportedIP: "45.33.20.3",
		LastReportedSecondaryIP: "45.33.20.4"}
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	for _, ip := range []string{"45.33.20.1", "45.33.20.2", "45.33.20.3", "45.33.20.4"} {
		if err := ws.validateManualClientIPs([]string{ip}); !errors.Is(err, errOwnNodeClientIP) {
			t.Errorf("own IP %s err = %v, want errOwnNodeClientIP", ip, err)
		}
	}
	if err := ws.validateManualClientIPs([]string{"45.33.10.9"}); err != nil {
		t.Fatalf("buyer IP refused as own: %v", err)
	}
}

func TestRound31WalletViewNoPanelProducts(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	view := walletView(&database.ResellerWallet{ResellerID: "r1"}, ws.loadPaygSettings())
	prices, _ := view["prices"].(map[string]any)
	if _, leaked := prices["panel_products"]; leaked {
		t.Fatalf("walletView leaks upstream panel_products: %v", prices)
	}
}

func TestRound31SingleDNSDelivery(t *testing.T) {
	g := &database.Gateway{ID: "gw", Enabled: true,
		ApprovalStatus:          database.GatewayApproved,
		ServerIP:                "45.33.30.1",
		LastReportedIP:          "45.33.30.1",
		LastReportedSecondaryIP: "45.33.30.2",
		GuideSecondary:          "45.33.30.2"}
	if p, s := gatewayDNSPair(g); p != "45.33.30.1" || s != "" {
		t.Fatalf("gateway pair = %q/%q, want primary only", p, s)
	}
	if got := sanitizeSecondaryDNS("45.33.30.1", "45.33.30.2", "45.33.30.2"); got != "" {
		t.Fatalf("sanitizeSecondaryDNS = %q, want empty", got)
	}
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.settings.PublicIP = "45.33.30.1"
	ws.settings.SecondaryPublicIP = "45.33.30.2"
	ws.settings.SetSecondaryServing(true)
	if p, s := ws.dnsPairForClient(nil, ws.settings.GetPublicIP()); p != "45.33.30.1" || s != "" {
		t.Fatalf("fallback pair = %q/%q, want primary only", p, s)
	}
}
