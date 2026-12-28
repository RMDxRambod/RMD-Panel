package web

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 34: the split-horizon fallback pick vets with the
// probe's own public-address rule. A CGNAT/TEST-NET/reserved
// LastReportedIP used to pass the partial check, shadow a
// valid ServerIP, and then be refused inside the probe, so
// the fallback silently never dialled.
func TestRound34ExternalProbeFallbackFullVetting(t *testing.T) {
	for _, bad := range []string{
		"100.64.1.5",   // CGNAT
		"198.51.100.9", // TEST-NET-2
		"203.0.113.5",  // TEST-NET-3
		"198.18.0.7",   // benchmarking
		"240.0.0.9",    // reserved
		"224.0.0.1",    // multicast
		"192.0.0.9",    // 192.0.0.0/24
		"2001:db8::1",  // documentation v6
		"fd00::1",      // ULA
		"10.10.34.35",  // split-horizon private
	} {
		gw := &database.Gateway{
			LastReportedIP: bad, ServerIP: "206.1.98.26"}
		if got := externalProbeFallbackIP(gw); got != "206.1.98.26" {
			t.Errorf("reported %s shadowed ServerIP: fallback=%q", bad, got)
		}
		gw.ServerIP = ""
		if got := externalProbeFallbackIP(gw); got != "" {
			t.Errorf("reported %s alone: fallback=%q, want empty", bad, got)
		}
	}
}

// Round 34: Private DNS ready only on TCP 853 (host-panel
// parity). A healthy custom-port DoT must not mint a ready
// hostname Android cannot use.
func TestRound34GatewayDotReadyRequires853(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := &database.Gateway{
		ID: "gw34", Enabled: true, ApprovalStatus: database.GatewayApproved,
		TransportHostname: "dns.example.ir", TransportsAvail: true,
		DoTRunning: true, DoTProbeOK: true, ProbeCheckedAt: now,
		CertNotAfter: now + 86400, LastHeartbeatAt: now,
		ExternalDoTProbeOK: true, ExternalProbeCheckedAt: now,
		DoTPort: 8853,
	}
	if ws.gatewayDotReady(gw, now) {
		t.Fatal("custom-port DoT read Private DNS ready")
	}
	gw.DoTPort = 853
	if !ws.gatewayDotReady(gw, now) {
		t.Fatal("853 DoT not ready")
	}
	gw.DoTPort = 0 // stored 0 = default 853
	if !ws.gatewayDotReady(gw, now) {
		t.Fatal("default-port DoT not ready")
	}
}
