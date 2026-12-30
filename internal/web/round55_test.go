package web

import (
	"strings"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 55: the reseller portal logout button only cleared
// localStorage; the server session stayed valid for 24h.
// Logout must be allowlisted, mapped to /api/auth/logout,
// and actually called by the page.
func TestRound55ResellerPortalLogout(t *testing.T) {
	if !resellerPortalAPIAllowed("logout") {
		t.Fatal("logout not allowlisted on reseller portal")
	}
	if !strings.Contains(resellerPortalPage, "api('logout'") {
		t.Fatal("portal page never calls logout API")
	}
}

// Round 55: a stored legacy guide_secondary must never be
// echoed by the public API (single DNS only).
func TestRound55PubGatewayViewHidesSecondary(t *testing.T) {
	ws := &WebServer{}
	g := &database.Gateway{
		ID: "g1", Name: "n", GuidePrimary: "203.0.113.1",
		GuideSecondary: "203.0.113.2",
	}
	view := pubGatewayView(ws, g, 0, 0)
	if view["guide_secondary"] != "" {
		t.Fatalf("guide_secondary echoed: %v", view["guide_secondary"])
	}
}
