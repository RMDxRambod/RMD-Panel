package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 18 Go2 + round 31: API deliveryFields follows the
// single-DNS rule (secondary always empty) + owner filter +
// public/private resolver removal as web.
func TestRound18DeliveryFields(t *testing.T) {
	apiInst, db, settings, cleanup := setupTestAPI(t)
	defer cleanup()
	settings.PublicIP = "203.0.113.99"
	own := database.Reseller{ID: "r-own", Username: "own", Enabled: true, NodeMode: database.NodeModeOwn}
	mm := database.Reseller{ID: "r-mm", Username: "mm", Enabled: true, NodeMode: database.NodeModeMaster}
	for _, r := range []database.Reseller{own, mm} {
		if err := db.SaveReseller(r); err != nil {
			t.Fatal(err)
		}
	}
	gws := []database.Gateway{
		{ID: "gw-own", OwnerResellerID: own.ID, ServerIP: "203.0.113.10", LastReportedIP: "203.0.113.11", Enabled: true, ApprovalStatus: "approved"},
		{ID: "gw-master", ServerIP: "203.0.113.30", Enabled: true, ApprovalStatus: "approved"},
		{ID: "gw-priv", OwnerResellerID: own.ID, ServerIP: "192.168.1.9", Enabled: true, ApprovalStatus: "approved"},
	}
	for _, g := range gws {
		if err := db.SaveGateway(g); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []database.LogicalNode{
		{ID: "n-own", GatewayID: "gw-own", TenantID: "tenant-n-own", Enabled: true},
		{ID: "n-master", GatewayID: "gw-master", TenantID: "tenant-n-master", Enabled: true},
		{ID: "n-priv", GatewayID: "gw-priv", TenantID: "tenant-n-priv", Enabled: true},
	} {
		if err := db.SaveLogicalNode(n); err != nil {
			t.Fatal(err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	cl := func(owner, node string) *database.Client {
		return &database.Client{ID: "c", OwnerResellerID: owner, NodeID: node}
	}
	cases := []struct {
		name         string
		client       *database.Client
		wantP, wantS string
	}{
		{"own single, alternate not delivered", cl(own.ID, "n-own"), "203.0.113.10", ""},
		{"own no node no leak", cl(own.ID, ""), "", ""},
		{"own on master node", cl(own.ID, "n-master"), "", ""},
		{"private gateway IP", cl(own.ID, "n-priv"), "", ""},
		{"master-mode master node", cl(mm.ID, "n-master"), "203.0.113.30", ""},
		{"master fallback single", cl("", ""), "203.0.113.99", ""},
	}
	for _, tc := range cases {
		_, p, sec, _ := apiInst.deliveryFields(req, tc.client)
		if p != tc.wantP || sec != tc.wantS {
			t.Errorf("%s: got (%q,%q) want (%q,%q)", tc.name, p, sec, tc.wantP, tc.wantS)
		}
	}
	settings.PublicIP = "127.0.0.1"
	if _, p, sec, _ := apiInst.deliveryFields(req, cl("", "")); p != "" || sec != "" {
		t.Errorf("loopback fallback leaked (%q,%q)", p, sec)
	}
}
