package web

import (
	"net"
	"strings"
	"testing"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
)

// Round 29: external hysteresis, 420s freshness, future-stamp
// throttle, stale-verdict clearing, inconclusive warnings,
// internal-node probed hostname, registered-IP caps.

func TestRound29ExternalHysteresis(t *testing.T) {
	now := time.Now().Unix()
	gw := &database.Gateway{ExternalDoTProbeOK: true, ExternalDoHInconclusive: true}
	netFail := coredns.TransportProbe{CheckedAt: now,
		DoTNetworkFailure: true, DoHNetworkFailure: true}
	for i := 1; i <= 2; i++ {
		applyExternalProbeVerdict(gw, netFail, 853, 8443)
		if !gw.ExternalDoTProbeOK || !gw.ExternalDoHInconclusive ||
			gw.ExternalDoTFailStreak != i || gw.ExternalDoHFailStreak != i {
			t.Fatalf("network failure %d did not hold verdict: %+v", i, gw)
		}
	}
	applyExternalProbeVerdict(gw, netFail, 853, 8443)
	if gw.ExternalDoTProbeOK || gw.ExternalDoHInconclusive || gw.ExternalDoTFailStreak != 3 {
		t.Fatalf("3rd network failure kept verdict: %+v", gw)
	}
	// Success resets; inconclusive preserves (round 34).
	gw.ExternalDoTFailStreak = 2
	applyExternalProbeVerdict(gw, coredns.TransportProbe{CheckedAt: now, DoTOK: true}, 853, 0)
	if !gw.ExternalDoTProbeOK || gw.ExternalDoTFailStreak != 0 {
		t.Fatalf("success did not reset streak: %+v", gw)
	}
	gw.ExternalDoTFailStreak = 2
	applyExternalProbeVerdict(gw, coredns.TransportProbe{CheckedAt: now, DoTInconclusive: true}, 853, 0)
	if gw.ExternalDoTProbeOK || !gw.ExternalDoTInconclusive || gw.ExternalDoTFailStreak != 2 {
		t.Fatalf("inconclusive did not preserve streak: %+v", gw)
	}
	// Hard failure (TLS/DNS: neither ok, inconclusive, nor
	// network) drops at once.
	gw.ExternalDoTProbeOK, gw.ExternalDoTInconclusive = true, false
	applyExternalProbeVerdict(gw, coredns.TransportProbe{CheckedAt: now}, 853, 0)
	if gw.ExternalDoTProbeOK || gw.ExternalDoTFailStreak != 0 {
		t.Fatalf("hard failure held verdict: %+v", gw)
	}
	// Unprobed transport untouched.
	gw.ExternalDoHProbeOK, gw.ExternalDoHFailStreak = true, 1
	applyExternalProbeVerdict(gw, netFail, 853, 0)
	if !gw.ExternalDoHProbeOK || gw.ExternalDoHFailStreak != 1 {
		t.Fatalf("unprobed transport mutated: %+v", gw)
	}
}

func TestRound29ProbeFreshnessAndThrottle(t *testing.T) {
	now := int64(1_800_000_000)
	if !probeFreshAt(now-419, now) || probeFreshAt(now-420, now) || probeFreshAt(now-421, now) {
		t.Fatal("probe freshness window is not 420s")
	}
	if !probeFreshAt(now+300, now) || probeFreshAt(now+301, now) {
		t.Fatal("future skew bound changed")
	}
	gw := &database.Gateway{ExternalProbeCheckedAt: now - 419}
	if !externalProbeFresh(gw, now) {
		t.Fatal("external freshness window is not 420s")
	}
	// Throttle: recent stamp throttles; far-future stamp is
	// invalid and must reprobe immediately.
	if !externalProbeThrottled(now-30, now) || externalProbeThrottled(now-61, now) {
		t.Fatal("throttle window wrong")
	}
	if externalProbeThrottled(now+301, now) || externalProbeThrottled(now+86400, now) {
		t.Fatal("far-future CheckedAt throttles reprobe")
	}
}

func TestRound29ToggleAndAcmeClearVerdicts(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.master.ir"
	now := time.Now().Unix()
	seed := func() {
		gw := database.Gateway{ID: "gw29", Name: "n", Enabled: true,
			ApprovalStatus: database.GatewayApproved, ACMEDomain: "dot.example.ir",
			DoHProbeOK: true, DoTProbeOK: true, ProbeCheckedAt: now, ProbeError: "x",
			ExternalDoHProbeOK: true, ExternalDoTInconclusive: true,
			ExternalDoHFailStreak: 2, ExternalDoTFailStreak: 1,
			ExternalProbeCheckedAt: now, ExternalProbeError: "y",
			CreatedAt: now, UpdatedAt: now}
		if err := db.SaveGateway(gw); err != nil {
			t.Fatal(err)
		}
	}
	assertCleared := func(what string) {
		t.Helper()
		stored, _ := db.GetGateway("gw29")
		if stored.DoHProbeOK || stored.DoTProbeOK || stored.ProbeCheckedAt != 0 ||
			stored.ProbeError != "" || stored.ExternalDoHProbeOK ||
			stored.ExternalDoTProbeOK || stored.ExternalDoHInconclusive ||
			stored.ExternalDoTInconclusive || stored.ExternalDoHFailStreak != 0 ||
			stored.ExternalDoTFailStreak != 0 || stored.ExternalProbeCheckedAt != 0 ||
			stored.ExternalProbeError != "" {
			t.Fatalf("%s did not clear all verdict fields: %+v", what, stored)
		}
	}
	seed()
	g, _ := db.GetGateway("gw29")
	if _, err := ws.gatewayAction(g, "doh-disable", map[string]any{}, now); err != nil {
		t.Fatal(err)
	}
	assertCleared("doh toggle")
	seed()
	g, _ = db.GetGateway("gw29")
	if _, err := ws.gatewayAction(g, "dot-enable", map[string]any{}, now); err != nil {
		t.Fatal(err)
	}
	assertCleared("dot toggle")
	// Hostname change clears; same hostname keeps.
	seed()
	g, _ = db.GetGateway("gw29")
	if _, err := ws.gatewayAction(g, "acme-set",
		map[string]any{"acme_domain": "dot.example.ir"}, now); err != nil {
		t.Fatal(err)
	}
	if stored, _ := db.GetGateway("gw29"); !stored.ExternalDoHProbeOK {
		t.Fatal("same-hostname acme-set cleared verdicts")
	}
	g, _ = db.GetGateway("gw29")
	if _, err := ws.gatewayAction(g, "acme-set",
		map[string]any{"acme_domain": "dot2.example.ir"}, now); err != nil {
		t.Fatal(err)
	}
	assertCleared("acme hostname change")
}

func TestRound29RegisteredIPCaps(t *testing.T) {
	rejected := []string{
		"0.0.0.0/0", "91.198.174.0/23", "91.198.0.0/16",
		"2606:4700::/63", "2606:4700::/32", "::/0",
		"10.0.0.5", "192.168.1.0/24", "172.16.0.0/24",
		"127.0.0.1", "100.64.0.1", "169.254.1.1",
		"198.51.100.7", "203.0.113.0/24", "240.0.0.1",
		"fd00::1", "fe80::1", "fec0::1", "2001:db8::1",
	}
	for _, raw := range rejected {
		if _, err := normalizeLogicalRegisteredIPs([]string{raw}); err == nil {
			t.Errorf("registered IP %q accepted, want rejected", raw)
		}
	}
	accepted := map[string]string{
		"91.198.174.10/24":     "91.198.174.0/24",
		"91.198.174.10":        "91.198.174.10",
		"2606:4700:4700::1111": "2606:4700:4700::1111",
		"2606:4700:4700::/64":  "2606:4700:4700::/64",
	}
	for raw, want := range accepted {
		got, err := normalizeLogicalRegisteredIPs([]string{raw})
		if err != nil || len(got) != 1 || got[0] != want {
			t.Errorf("registered IP %q = %v, %v; want %s", raw, got, err, want)
		}
	}
	if isGlobalIP(net.ParseIP("fec0::1")) {
		t.Error("isGlobalIP(fec0::1) = true, want false")
	}
}

func TestRound29InconclusiveWarningSurfaces(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.master.ir"
	now := time.Now().Unix()
	gw := database.Gateway{ID: "gw29i", Name: "n", Enabled: true,
		ApprovalStatus:    database.GatewayApproved,
		TransportHostname: "dns.example.ir", TransportsAvail: true,
		DoTRunning: true, DoTProbeOK: true, ProbeCheckedAt: now,
		CertNotAfter: now + 86400, LastHeartbeatAt: now,
		ExternalDoTInconclusive: true, ExternalProbeCheckedAt: now,
		CreatedAt: now, UpdatedAt: now}
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	if ws.gatewayDotReady(&gw, now) {
		t.Fatal("inconclusive gateway ready")
	}
	guide := ws.dotGuideText(&gw, now)
	for _, want := range []string{"از بیرون تأیید نشده", "not verified from outside"} {
		if !strings.Contains(guide, want) {
			t.Fatalf("guide missing %q: %s", want, guide)
		}
	}
	view := ws.viewGateway(&gw, now)
	if view.DotExternalVerification != "inconclusive" ||
		!strings.Contains(view.DotWarning, "از بیرون تأیید نشده") ||
		!strings.Contains(view.DotWarning, "not verified from outside") {
		t.Fatalf("view warning missing: %+v", view)
	}
	// Verified ready carries no warning.
	gw.ExternalDoTProbeOK, gw.ExternalDoTInconclusive = true, false
	if v, w := gatewayExternalVerification(&gw, true); v != "verified" || w != "" {
		t.Fatalf("verified basis = %q/%q", v, w)
	}
	// DoT verified carries no DoT warning; the plain 53 path
	// is a separate verdict and honestly stays unverified
	// here (no plain report/probe on this fixture).
	guide = ws.dotGuideText(&gw, now)
	if strings.Contains(guide, "راستی‌آزمایی خارجی از این پنل ممکن نبود") {
		t.Fatal("verified guide carries DoT unverified warning")
	}
	if !strings.Contains(guide, "DNS ساده از بیرون تأیید نشده") {
		t.Fatal("guide hides the unverified plain path")
	}
}

func TestRound29ExternalProbeHostRegistered(t *testing.T) {
	gw := &database.Gateway{ACMEDomain: "dot.example.ir"}
	if !externalProbeHostRegistered(gw, "dot.example.ir") {
		t.Fatal("registered acme host refused")
	}
	if externalProbeHostRegistered(gw, "evil.example.ir") ||
		externalProbeHostRegistered(gw, "") ||
		externalProbeHostRegistered(nil, "dot.example.ir") {
		t.Fatal("unregistered host accepted for external probe")
	}
	gw.TransportHostname = "shared.example.ir"
	if !externalProbeHostRegistered(gw, "shared.example.ir") {
		t.Fatal("shared transport host refused")
	}
}

func TestRound29InternalNodeProbedHostname(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.rmd.ir"
	now := time.Now().Unix()
	// Reseller whose subdomain the internal cert covers, but
	// the internal probe probed the panel name: not ready.
	if err := db.SaveReseller(database.Reseller{ID: "r29", Username: "r29",
		Enabled: true, NodeMode: database.NodeModeMaster,
		SubDomain: "sub.reseller.ir", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	seedReadyTransport(t, ws, "sub.reseller.ir")
	ws.SetTransportProbeHook(func() InternalProbeState {
		return InternalProbeState{Hostname: "panel.rmd.ir", DoTOK: true, DoHOK: true, CheckedAt: now}
	})
	client := &database.Client{Name: "buyer", OwnerResellerID: "r29"}
	c := ws.privateDNSForClient(client)
	if c.Ready || c.DoTReady || c.Hostname != "" {
		t.Fatalf("reseller hostname ready on another name's probe: %+v", c)
	}
	// Probed hostname matches: ready, explicitly internal-only.
	ws.SetTransportProbeHook(func() InternalProbeState {
		return InternalProbeState{Hostname: "sub.reseller.ir", DoTOK: true, DoHOK: true, CheckedAt: time.Now().Unix()}
	})
	c = ws.privateDNSForClient(client)
	if !c.Ready || !c.DoTReady || c.Hostname != "sub.reseller.ir" {
		t.Fatalf("matching probed hostname not ready: %+v", c)
	}
	if c.ExternalVerification != "internal_probe_only" ||
		!strings.Contains(c.Warning, "probe داخلی") ||
		!strings.Contains(c.Warning, "از بیرون تأیید نشده") ||
		!strings.Contains(c.Warning, "not verified from outside") {
		t.Fatalf("internal-only warning missing: %+v", c)
	}
}
