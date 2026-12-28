package web

import (
	"strings"
	"testing"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
)

// Round 34 host-panel parity on the Go panel: the split-horizon
// fallback comes from every proven address, the verdict-write
// guard accepts the fallback in any proven field, the stored
// error is capped per leg, and ready on an inconclusive verdict
// rests on the node's fresh internal probe with an explicit
// fa/en warning.

func TestRound34FallbackFromAllProvenAddresses(t *testing.T) {
	const nodeIP = "206.1.98.26"
	cases := []struct {
		name string
		gw   *database.Gateway
		want string
	}{
		{"secondary only, private bind in server_ip",
			&database.Gateway{ServerIP: "10.10.34.35",
				LastReportedSecondaryIP: nodeIP}, nodeIP},
		{"last reported only, private bind in server_ip",
			&database.Gateway{ServerIP: "10.10.34.35",
				LastReportedIP: nodeIP}, nodeIP},
		{"server_ip only",
			&database.Gateway{ServerIP: nodeIP}, nodeIP},
		{"non-public candidates do not shadow secondary",
			&database.Gateway{LastReportedIP: "100.64.1.1",
				ServerIP:                "203.0.113.5",
				LastReportedSecondaryIP: nodeIP}, nodeIP},
		{"typed guide values are never a fallback",
			&database.Gateway{ServerIP: "10.10.34.35",
				GuidePrimary: nodeIP, GuidePublicIP: nodeIP,
				GuideSecondary: nodeIP}, ""},
		{"nothing proven", &database.Gateway{}, ""},
		{"nil gateway", nil, ""},
	}
	for _, tc := range cases {
		if got := externalProbeFallbackIP(tc.gw); got != tc.want {
			t.Errorf("%s: fallback = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestRound34VerdictGuardAcceptsAnyProvenField(t *testing.T) {
	const nodeIP = "206.1.98.26"
	// Probed via the secondary; a heartbeat then filled the
	// higher-priority last-reported field with another public
	// address. The fallback is still proven, so the verdict
	// must land (the old picked-fallback equality discarded it
	// forever, leaving a stale error/checked_at).
	cur := &database.Gateway{
		ServerIP: "10.10.34.35", LastReportedIP: "45.33.20.9",
		LastReportedSecondaryIP: nodeIP,
	}
	if externalProbeFallbackIP(cur) == nodeIP {
		t.Fatal("test setup: picked fallback should differ")
	}
	if !externalProbeFallbackStillProven(cur, nodeIP) {
		t.Fatal("fallback in secondary rejected by guard")
	}
	// Same address now carried by last-reported instead.
	cur = &database.Gateway{ServerIP: "10.10.34.35", LastReportedIP: nodeIP}
	if !externalProbeFallbackStillProven(cur, nodeIP) {
		t.Fatal("fallback in last-reported rejected by guard")
	}
	// Gateway moved: fallback no longer proven anywhere.
	cur = &database.Gateway{ServerIP: "45.33.20.9",
		LastReportedIP: "45.33.20.10"}
	if externalProbeFallbackStillProven(cur, nodeIP) {
		t.Fatal("stale fallback accepted by guard")
	}
	// No fallback dialled: always passes.
	if !externalProbeFallbackStillProven(cur, "") {
		t.Fatal("empty fallback rejected by guard")
	}
	if externalProbeFallbackStillProven(cur, "10.10.34.35") {
		t.Fatal("private fallback accepted by guard")
	}
}

func TestRound34ExternalErrorCappedPerLeg(t *testing.T) {
	now := time.Now().Unix()
	dotLeg := "external DoT dns.my-dns.cc.cd:853 via 206.1.98.26: " +
		strings.Repeat("x", 700) + " Next step: dot"
	dohLeg := "external DoH dns.my-dns.cc.cd:8443 via 206.1.98.26: " +
		strings.Repeat("y", 700) + " Next step: doh"
	gw := &database.Gateway{}
	applyExternalProbeVerdict(gw, coredns.TransportProbe{
		CheckedAt: now, DoTInconclusive: true, DoHInconclusive: true,
		DoTNetworkFailure: true, DoHNetworkFailure: true,
		Error: dotLeg + "; " + dohLeg,
	}, 853, 8443)
	if !gw.ExternalDoTInconclusive || !gw.ExternalDoHInconclusive {
		t.Fatalf("inconclusive verdict not stored: %+v", gw)
	}
	// Neither leg's diagnosis/next step is cut by the combined
	// length (the old combined 1024 cap ate the DoH leg).
	if !strings.Contains(gw.ExternalProbeError, "Next step: dot") ||
		!strings.Contains(gw.ExternalProbeError, "Next step: doh") {
		t.Fatalf("per-leg diagnosis truncated: %q", gw.ExternalProbeError)
	}
	for _, leg := range strings.Split(gw.ExternalProbeError, "; ") {
		if len([]rune(leg)) > nodeReportErrorCap {
			t.Fatalf("leg over cap: %d runes", len([]rune(leg)))
		}
	}
	// A single over-long leg is still capped.
	gw2 := &database.Gateway{}
	applyExternalProbeVerdict(gw2, coredns.TransportProbe{
		CheckedAt: now, Error: strings.Repeat("z", 3000),
	}, 853, 0)
	if len([]rune(gw2.ExternalProbeError)) > nodeReportErrorCap {
		t.Fatalf("single leg not capped: %d runes",
			len([]rune(gw2.ExternalProbeError)))
	}
}

func TestRound34ReadyOnFreshInternalProbeWithWarning(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := &database.Gateway{
		ID: "gw34", Enabled: true,
		ApprovalStatus:    database.GatewayApproved,
		TransportHostname: "dns.example.ir", TransportsAvail: true,
		DoTRunning: true, DoTProbeOK: true, ProbeCheckedAt: now,
		CertNotAfter: now + 86400, LastHeartbeatAt: now,
		ExternalDoTInconclusive: true, ExternalProbeCheckedAt: now,
	}
	if !ws.gatewayDotReady(gw, now) {
		t.Fatal("not ready on fresh internal probe + inconclusive external")
	}
	verification, warning := gatewayExternalVerification(gw, true)
	if verification != "inconclusive" {
		t.Fatalf("verification = %q, want inconclusive", verification)
	}
	for _, want := range []string{
		"هشدار", "تست داخلی تازهٔ خود نود", "نه بررسی بیرونی موفق",
		"Warning", "fresh internal probe",
		"not on a successful outside check",
	} {
		if !strings.Contains(warning, want) {
			t.Fatalf("warning %q missing %q", warning, want)
		}
	}
	// Inconclusive alone never mints ready: the node's own
	// probe must be fresh and ok, and the external verdict
	// itself must be fresh.
	stale := *gw
	stale.ProbeCheckedAt = now - 1000
	if ws.gatewayDotReady(&stale, now) {
		t.Fatal("ready without fresh internal probe")
	}
	notOK := *gw
	notOK.DoTProbeOK = false
	if ws.gatewayDotReady(&notOK, now) {
		t.Fatal("ready without ok internal probe")
	}
	staleExt := *gw
	staleExt.ExternalProbeCheckedAt = now - 1000
	if ws.gatewayDotReady(&staleExt, now) {
		t.Fatal("ready with stale external verdict")
	}
}
