package web

import (
	"strings"
	"testing"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
)

// Round 43: the external probe may store ok=true WITH
// inconclusive=true (panel could not dial the node port, but
// the public record was verified via both DoH providers on
// 443; ready rests on the node's fresh internal probe plus
// that record). Every surface must then read ready WITH the
// explicit inconclusive warning -- never "verified", which
// would claim an external dial that never happened.
// Inconclusive alone (ok=false) still never mints ready, and
// a definite hard failure still drops the verdict at once.

func TestRound43OKInconclusiveReadyWithWarning(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.master.ir"
	now := time.Now().Unix()
	gw := database.Gateway{ID: "gw43", Name: "turkey",
		Enabled: true, ApprovalStatus: database.GatewayApproved,
		ServerIP: "206.1.98.26", ConfigVersion: 1,
		TransportHostname: "dns.my-dns.cc.cd",
		TransportsAvail:   true, DoTRunning: true, DoHRunning: true,
		DoHProbeOK: true, DoTProbeOK: true, ProbeCheckedAt: now,
		ExternalDoHProbeOK: true, ExternalDoTProbeOK: true,
		ExternalDoHInconclusive: true, ExternalDoTInconclusive: true,
		ExternalProbeCheckedAt: now,
		CertNotAfter:           now + 86400, LastHeartbeatAt: now,
		LastReportedStatus: "serving", LastHealthStatus: "serving",
		CreatedAt: now, UpdatedAt: now}
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveLogicalNode(database.LogicalNode{
		ID: "node43", GatewayID: "gw43", TenantID: "t1",
		Name: "turkey", Enabled: true, Plan: "gaming",
		CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	// Ready on fresh internal probe + verified record...
	if !ws.gatewayDotReady(&gw, now) {
		t.Fatal("ok+inconclusive gateway not ready")
	}
	// ...but classified inconclusive with the warning,
	// never verified.
	verification, warning := gatewayExternalVerification(&gw, true)
	if verification != "inconclusive" {
		t.Fatalf("verification = %q, want inconclusive", verification)
	}
	for _, want := range []string{
		"از این پنل قابل راستی‌آزمایی نیست",
		"تست داخلی تازهٔ خود نود",
		"نه بررسی بیرونی موفق",
		"not verified from outside",
		"not on a successful outside check",
	} {
		if !strings.Contains(warning, want) {
			t.Fatalf("warning %q missing %q", warning, want)
		}
	}
	view := ws.viewGateway(&gw, now)
	if !view.DotReady || view.DotExternalVerification != "inconclusive" ||
		!strings.Contains(view.DotWarning, "not verified from outside") {
		t.Fatalf("view = ready=%v verification=%q warning=%q",
			view.DotReady, view.DotExternalVerification, view.DotWarning)
	}
	guide := ws.dotGuideText(&gw, now)
	if !strings.Contains(guide, "آماده است") ||
		!strings.Contains(guide, "از بیرون تأیید نشده") {
		t.Fatalf("guide missing ready+warning: %q", guide)
	}
	// Buyer contract: ready, hostname advertised, basis
	// inconclusive with warning, egress-blocked flag set.
	client := &database.Client{ID: "c43", Name: "buyer",
		NodeID: "node43", Enabled: true}
	c := ws.privateDNSForClient(client)
	if !c.Ready || !c.DoTReady || !c.DoHReady ||
		c.Hostname != "dns.my-dns.cc.cd" {
		t.Fatalf("buyer contract not ready: %+v", c)
	}
	if c.ExternalVerification != "inconclusive" ||
		!strings.Contains(c.Warning, "not verified from outside") ||
		!c.PanelEgressBlocked {
		t.Fatalf("buyer contract basis wrong: %+v", c)
	}
	// Stale internal probe: ok+inconclusive external verdict
	// alone never keeps ready (the fresh internal probe is
	// half the basis).
	stale := gw
	stale.ProbeCheckedAt = now - 1000
	if ws.gatewayDotReady(&stale, now) {
		t.Fatal("ready without fresh internal probe")
	}
	// Inconclusive alone (record unverifiable) never mints
	// ready, exactly as before round 43.
	plain := gw
	plain.ExternalDoTProbeOK, plain.ExternalDoHProbeOK = false, false
	if ws.gatewayDotReady(&plain, now) {
		t.Fatal("plain inconclusive minted ready")
	}
	if v, _ := gatewayExternalVerification(&plain, false); v != "inconclusive" {
		t.Fatalf("plain inconclusive verification = %q", v)
	}
	// Verified shape unchanged: ok without inconclusive.
	verified := gw
	verified.ExternalDoTInconclusive = false
	verified.ExternalDoHInconclusive = false
	if v, w := gatewayExternalVerification(&verified, true); v != "verified" || w != "" {
		t.Fatalf("verified basis = %q/%q", v, w)
	}
}

func TestRound43ApplyExternalProbeVerdictOKInconclusive(t *testing.T) {
	now := time.Now().Unix()
	gw := &database.Gateway{ExternalDoTFailStreak: 2, ExternalDoHFailStreak: 2}
	applyExternalProbeVerdict(gw, coredns.TransportProbe{
		DoTOK: true, DoHOK: true,
		DoTInconclusive: true, DoHInconclusive: true,
		CheckedAt: now, Error: "external DoT: record verified, panel could not dial",
	}, 853, 8443)
	if !gw.ExternalDoTProbeOK || !gw.ExternalDoHProbeOK ||
		!gw.ExternalDoTInconclusive || !gw.ExternalDoHInconclusive ||
		gw.ExternalDoTFailStreak != 0 || gw.ExternalDoHFailStreak != 0 {
		t.Fatalf("ok+inconclusive not stored: %+v", gw)
	}
	// A definite hard failure (unanimously wrong record)
	// drops ok AND inconclusive at once, no hysteresis.
	applyExternalProbeVerdict(gw, coredns.TransportProbe{
		CheckedAt: now + 60, Error: "external DoT: public record wrong",
	}, 853, 8443)
	if gw.ExternalDoTProbeOK || gw.ExternalDoHProbeOK ||
		gw.ExternalDoTInconclusive || gw.ExternalDoHInconclusive {
		t.Fatalf("hard failure did not drop verdict: %+v", gw)
	}
	// Re-establish, then a definite NETWORK failure (healthy
	// control, refusing node) is held by hysteresis with the
	// inconclusive basis intact for two failures.
	applyExternalProbeVerdict(gw, coredns.TransportProbe{
		DoTOK: true, DoTInconclusive: true, CheckedAt: now + 120,
	}, 853, 0)
	applyExternalProbeVerdict(gw, coredns.TransportProbe{
		DoTNetworkFailure: true, CheckedAt: now + 180,
		Error: "external DoT: connection refused",
	}, 853, 0)
	if !gw.ExternalDoTProbeOK || !gw.ExternalDoTInconclusive ||
		gw.ExternalDoTFailStreak != 1 {
		t.Fatalf("hysteresis lost ok+inconclusive: %+v", gw)
	}
}
