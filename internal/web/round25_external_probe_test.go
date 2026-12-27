package web

import (
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 25 live bug: node self-probe can hairpin and report ready
// while external DoT is refused/plaintext. Panel ready requires a
// fresh external probe too.
func TestRound25ExternalProbeGatesReady(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := &database.Gateway{
		ID: "gw25", Enabled: true, ApprovalStatus: database.GatewayApproved,
		TransportHostname: "dns.example.ir", TransportsAvail: true,
		DoTRunning: true, DoHRunning: true, DoTProbeOK: true, DoHProbeOK: true,
		ProbeCheckedAt: now, CertNotAfter: now + 86400, LastHeartbeatAt: now,
	}
	if ws.gatewayDotReady(gw, now) {
		t.Fatal("ready without external probe")
	}
	gw.ExternalDoTProbeOK = true
	gw.ExternalProbeCheckedAt = now
	if !ws.gatewayDotReady(gw, now) {
		t.Fatal("not ready with fresh external probe")
	}
	gw.ExternalProbeCheckedAt = now - 181
	if ws.gatewayDotReady(gw, now) {
		t.Fatal("ready with stale external probe")
	}
}
