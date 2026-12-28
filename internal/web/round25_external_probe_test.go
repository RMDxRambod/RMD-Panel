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
	gw.ExternalProbeCheckedAt = now - 421 // round 29: freshness window is 420s
	if ws.gatewayDotReady(gw, now) {
		t.Fatal("ready with stale external probe")
	}
}

// Round 26 live bug: shared-host panel egress to TCP 853 is
// blocked, external DoT probe EOF forever, ready never lit up
// while DoH answered real queries from a phone. A failed
// control probe makes the verdict inconclusive; ready rests on
// the node's fresh probe. Disabled-in-this-panel and a future
// node probe timestamp must never read ready either.
func TestRound26InconclusiveExternalProbeReady(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	off := false
	gw := &database.Gateway{
		ID: "gw26", Enabled: true, ApprovalStatus: database.GatewayApproved,
		TransportHostname: "dns.example.ir", TransportsAvail: true,
		DoTRunning: true, DoTProbeOK: true, ProbeCheckedAt: now,
		CertNotAfter: now + 86400, LastHeartbeatAt: now,
		ExternalDoTInconclusive: true, ExternalProbeCheckedAt: now,
	}
	if !ws.gatewayDotReady(gw, now) {
		t.Fatal("not ready with inconclusive external probe")
	}
	gw.DoTEnabled = &off
	if ws.gatewayDotReady(gw, now) {
		t.Fatal("ready while DoT disabled in this panel")
	}
	gw.DoTEnabled = nil
	gw.ProbeCheckedAt = now + 3600
	if ws.gatewayDotReady(gw, now) {
		t.Fatal("ready with future node probe timestamp")
	}
}
