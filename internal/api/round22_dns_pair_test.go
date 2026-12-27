package api

import (
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 22: API delivery pair is the distinct reported second
// address of the same gateway, else honest single-address.
func TestRound22APIDeliveryPair(t *testing.T) {
	mk := func(sec string) *deliveryResolver {
		g := &database.Gateway{ID: "gw", Enabled: true,
			ApprovalStatus:          database.GatewayApproved,
			ServerIP:                "203.0.113.10",
			LastReportedIP:          "203.0.113.10",
			LastReportedSecondaryIP: sec,
			GuidePrimary:            "198.51.100.7"}
		return &deliveryResolver{
			gateways: map[string]*database.Gateway{"gw": g},
			nodes: map[string]*database.LogicalNode{
				"n": {ID: "n", GatewayID: "gw", Enabled: true}},
			modes: map[string]string{},
		}
	}
	c := &database.Client{NodeID: "n"}
	if p, s := mk("203.0.113.11").pair(c); p != "203.0.113.10" || s != "203.0.113.11" {
		t.Fatalf("pair = %q/%q", p, s)
	}
	if p, s := mk("").pair(c); p != "203.0.113.10" || s != "" {
		t.Fatalf("single = %q/%q", p, s)
	}
	if p, s := mk("203.0.113.10").pair(c); s != "" || p == s {
		t.Fatalf("duplicate leaked = %q/%q", p, s)
	}
	if p, s := mk("1.1.1.1").pair(c); s != "" {
		t.Fatalf("public resolver leaked = %q/%q", p, s)
	}
	if apiPairStatus("203.0.113.10", "") != "single" ||
		apiPairStatus("203.0.113.10", "203.0.113.11") != "pair" ||
		apiPairStatus("", "") != "none" {
		t.Fatal("apiPairStatus wrong")
	}
}
