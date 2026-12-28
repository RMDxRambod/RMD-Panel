package web

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 22 + round 31 (all networks/devices): single-DNS —
// only the Primary is delivered and the second field always
// stays empty, even when the same gateway reports a distinct
// second serving address. No duplicate, no other node, no
// public resolver, no typed guide value.
func TestRound22DNSPairSameNodeOnly(t *testing.T) {
	base := database.Gateway{ID: "gw", Enabled: true,
		ApprovalStatus: database.GatewayApproved,
		ServerIP:       "203.0.113.10", LastReportedIP: "203.0.113.10"}
	cases := []struct {
		name string
		mut  func(*database.Gateway)
		p, s string
	}{
		{"single", func(g *database.Gateway) {}, "203.0.113.10", ""},
		{"reported secondary not delivered", func(g *database.Gateway) {
			g.LastReportedSecondaryIP = "203.0.113.11"
		}, "203.0.113.10", ""},
		{"duplicate secondary cleared", func(g *database.Gateway) {
			g.LastReportedSecondaryIP = "203.0.113.10"
		}, "203.0.113.10", ""},
		{"public resolver secondary cleared", func(g *database.Gateway) {
			g.LastReportedSecondaryIP = "1.1.1.1"
		}, "203.0.113.10", ""},
		{"typed guide secondary ignored", func(g *database.Gateway) {
			g.GuideSecondary = "198.51.100.7"
		}, "203.0.113.10", ""},
		{"typed guide primary ignored", func(g *database.Gateway) {
			g.GuidePrimary = "198.51.100.7"
		}, "203.0.113.10", ""},
	}
	for _, tc := range cases {
		g := base
		tc.mut(&g)
		p, s := gatewayDNSPair(&g)
		if p != tc.p || s != tc.s {
			t.Errorf("%s: pair = %q/%q, want %q/%q", tc.name, p, s, tc.p, tc.s)
		}
		want := "single"
		if got := dnsPairStatus(p, s); got != want {
			t.Errorf("%s: status = %q, want %q", tc.name, got, want)
		}
	}
	if dnsPairStatus("", "") != "none" {
		t.Fatal("empty pair must be none")
	}
}

// A heartbeat that stops reporting the second address clears
// it; a duplicate/public report never stores.
func TestRound22HeartbeatSecondaryLifecycle(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := database.Gateway{ID: "gw-sec", Name: "sec", Enabled: true,
		ApprovalStatus: database.GatewayApproved,
		ServerIP:       "203.0.113.10", ConfigVersion: 1,
		CreatedAt: now, UpdatedAt: now}
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	report := func(sec string, at int64) database.Gateway {
		g := gw
		rep := &nodeReport{State: "serving", PublicIP: "203.0.113.10",
			SecondaryPublicIP: sec}
		rep.Health.State = "serving"
		if err := ws.recordGatewayReport(&g, rep, at); err != nil {
			t.Fatal(err)
		}
		stored, err := db.GetGateway(gw.ID)
		if err != nil || stored == nil {
			t.Fatalf("stored = %v %v", stored, err)
		}
		gw = *stored
		return gw
	}
	if got := report("203.0.113.11", now); got.LastReportedSecondaryIP != "203.0.113.11" {
		t.Fatalf("secondary not stored: %+v", got)
	}
	if p, s := gatewayDNSPair(&gw); p != "203.0.113.10" || s != "" {
		t.Fatalf("single after report = %q/%q", p, s)
	}
	if got := report("", now+60); got.LastReportedSecondaryIP != "" {
		t.Fatalf("secondary not cleared: %+v", got)
	}
	if got := report("203.0.113.10", now+120); got.LastReportedSecondaryIP != "" {
		t.Fatalf("duplicate secondary stored: %+v", got)
	}
	if got := report("8.8.8.8", now+180); got.LastReportedSecondaryIP != "" {
		t.Fatalf("public resolver secondary stored: %+v", got)
	}
}

// Built-in node: a secondary is never advertised (round 31),
// serving or not; delivery stays single-DNS.
func TestRound22BuiltinSecondaryServingGate(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.settings.PublicIP = "203.0.113.10"
	ws.settings.SecondaryPublicIP = "203.0.113.11"
	ws.settings.SetSecondaryServing(false)
	if p, s := ws.dnsPairForClient(nil, ws.settings.GetPublicIP()); p != "203.0.113.10" || s != "" {
		t.Fatalf("not-serving pair = %q/%q, want single", p, s)
	}
	ws.settings.SetSecondaryServing(true)
	if p, s := ws.dnsPairForClient(nil, ws.settings.GetPublicIP()); p != "203.0.113.10" || s != "" {
		t.Fatalf("serving pair = %q/%q, want single", p, s)
	}
	// NOTE round 31: settingsView (server.go, outside this
	// round's file scope) still derives "pair" from
	// SecondaryServing for the admin settings card; delivery
	// itself is single everywhere above.
}
