package web

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
)

// Plain-path regression (server panel): verified only on a
// fresh external UDP+TCP success, inconclusive warned never
// definite, listener-down named, admin diagnosis carries the
// exact refused source IP, non-admin views strip it, and the
// subscription test names the REFUSED cause + exact next
// steps without leaking another buyer's IP.

func plainTestGateway(now int64) *database.Gateway {
	rep := plainDNSReport{
		UDPListening: true, TCPListening: true, Port: 53,
		BindAddress: "45.33.20.9:53", FirewallOK: true,
		Scope: "gateway", LastQueryAt: now - 60,
		LastQueryIP: "203.0.113.10", LastQueryProtocol: "UDP",
		RefusedCount: 7, LastRefusedAt: now - 30,
		LastRefusedIP: "203.0.113.99", LastRefusedProtocol: "UDP",
		ReceivedAt: now,
	}
	raw, _ := json.Marshal(rep)
	return &database.Gateway{
		ID: "gw-plain", Enabled: true,
		ApprovalStatus:  database.GatewayApproved,
		ServerIP:        "45.33.20.9",
		LastHeartbeatAt: now, PlainDNSJSON: string(raw),
	}
}

func setPlainProbe(g *database.Gateway, probe plainProbeStored) {
	raw, _ := json.Marshal(probe)
	g.PlainProbeJSON = string(raw)
}

func TestPlainDNSVerdictHonesty(t *testing.T) {
	now := time.Now().Unix()
	gw := plainTestGateway(now)
	// Listener up but no external probe: not verified.
	verified, inconclusive, status := plainDNSVerdict(gw, now)
	if verified || inconclusive ||
		!strings.Contains(status, "تأیید نشده") {
		t.Fatalf("unprobed plain path claimed verified: %t %t %q",
			verified, inconclusive, status)
	}
	// Fresh external UDP+TCP success: verified.
	setPlainProbe(gw, plainProbeStored{
		PlainDNSProbe: coredns.PlainDNSProbe{
			UDPOK: true, TCPOK: true, UDPRcode: "REFUSED",
			TCPRcode: "REFUSED", CheckedAt: now},
		IP: "45.33.20.9"})
	verified, _, status = plainDNSVerdict(gw, now)
	if !verified || !strings.Contains(status, "تأیید شده") {
		t.Fatalf("fresh external success not verified: %q", status)
	}
	// Stale probe: not verified.
	setPlainProbe(gw, plainProbeStored{
		PlainDNSProbe: coredns.PlainDNSProbe{
			UDPOK: true, TCPOK: true, CheckedAt: now - 421},
		IP: "45.33.20.9"})
	if verified, _, _ = plainDNSVerdict(gw, now); verified {
		t.Fatal("stale plain probe claimed verified")
	}
	// Inconclusive: warned, never verified.
	setPlainProbe(gw, plainProbeStored{
		PlainDNSProbe: coredns.PlainDNSProbe{
			UDPInconclusive: true, TCPInconclusive: true,
			CheckedAt: now, Error: "control also failed"},
		IP: "45.33.20.9"})
	verified, inconclusive, status = plainDNSVerdict(gw, now)
	if verified || !inconclusive ||
		!strings.Contains(status, "هشدار") ||
		!strings.Contains(status, "تأیید نشده") {
		t.Fatalf("inconclusive misreported: %t %t %q",
			verified, inconclusive, status)
	}
	// Listener down beats a stale verified probe.
	rep, _ := gatewayPlainReport(gw)
	rep.UDPListening = false
	rep.BindError = "bind DNS UDP 45.33.20.9:53: address already in use"
	raw, _ := json.Marshal(rep)
	gw.PlainDNSJSON = string(raw)
	setPlainProbe(gw, plainProbeStored{
		PlainDNSProbe: coredns.PlainDNSProbe{
			UDPOK: true, TCPOK: true, CheckedAt: now - 421},
		IP: "45.33.20.9"})
	verified, _, status = plainDNSVerdict(gw, now)
	if verified || !strings.Contains(status, "UDP") ||
		strings.Contains(status, "already in use") {
		t.Fatalf("listener down not named or raw error leaked: %q", status)
	}
	if diag := plainDNSDiagnosis(gw, now); !strings.Contains(
		diag, "already in use") {
		t.Fatalf("admin diagnosis missing bind error: %q", diag)
	}
}

func TestPlainDNSDiagnosisAndRoleStripping(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := plainTestGateway(now)
	diag := plainDNSDiagnosis(gw, now)
	for _, want := range []string{
		"203.0.113.99", "REFUSED", "203.0.113.10",
		"فایروال مسیر ساده",
	} {
		if !strings.Contains(diag, want) {
			t.Fatalf("diagnosis missing %q: %q", want, diag)
		}
	}
	admin := ws.viewGatewayForRole(gw, now, roleAdmin)
	if admin.PlainDNS == nil ||
		admin.PlainDNS.LastRefusedIP != "203.0.113.99" ||
		!strings.Contains(admin.PlainDNSStatus, "203.0.113.99") {
		t.Fatalf("admin view missing plain diagnosis: %+v", admin.PlainDNS)
	}
	other := ws.viewGatewayForRole(gw, now, "operator")
	if other.PlainDNS != nil || other.PlainDNSJSON != "" ||
		other.PlainProbeJSON != "" {
		t.Fatal("non-admin view leaked plain report")
	}
}

func TestPlainProbeHysteresis(t *testing.T) {
	now := time.Now().Unix()
	gw := plainTestGateway(now)
	ok := coredns.PlainDNSProbe{UDPOK: true, TCPOK: true, CheckedAt: now}
	applyPlainProbeVerdict(gw, ok, "45.33.20.9")
	fail := coredns.PlainDNSProbe{CheckedAt: now, Error: "timeout"}
	applyPlainProbeVerdict(gw, fail, "45.33.20.9")
	probe, _ := gatewayPlainProbe(gw)
	if !probe.Verified() || probe.FailStreak != 1 {
		t.Fatalf("first failure dropped verified verdict: %+v", probe)
	}
	applyPlainProbeVerdict(gw, fail, "45.33.20.9")
	applyPlainProbeVerdict(gw, fail, "45.33.20.9")
	probe, _ = gatewayPlainProbe(gw)
	if probe.Verified() {
		t.Fatalf("third failure kept verified verdict: %+v", probe)
	}
}

func TestDNSTestRefusedDiagnosisNoLeak(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := plainTestGateway(now)
	if err := db.SaveGateway(*gw); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveLogicalNode(database.LogicalNode{
		ID: "node-plain", GatewayID: gw.ID, TenantID: "t1",
		Name: "plain", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	// Buyer whose current IP is the refused source.
	client := &database.Client{
		Name: "buyer", NodeID: "node-plain",
		AllowedIPs: []string{"192.0.2.55"},
	}
	out := ws.dnsTestForClient(client, "203.0.113.99",
		privateDNSContract{})
	if !out.RefusedSeen ||
		!strings.Contains(out.Diagnosis, "REFUSED") ||
		!strings.Contains(out.Diagnosis, "یکی نیست") {
		t.Fatalf("refused cause not named: %+v", out)
	}
	if len(out.NextSteps) < 3 {
		t.Fatalf("exact next steps missing: %v", out.NextSteps)
	}
	joined := strings.Join(out.NextSteps, " ")
	for _, want := range []string{"همان اینترنت", "Secondary", "خالی", "سینک"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("next steps missing %q: %q", want, joined)
		}
	}
	// Another buyer: the refused IP is not theirs and must
	// not be shown or matched.
	other := &database.Client{
		Name: "other", NodeID: "node-plain",
		AllowedIPs: []string{"192.0.2.56"},
	}
	out = ws.dnsTestForClient(other, "192.0.2.56",
		privateDNSContract{})
	if out.RefusedSeen ||
		strings.Contains(out.Diagnosis, "203.0.113.99") ||
		strings.Contains(strings.Join(out.NextSteps, " "),
			"203.0.113.99") {
		t.Fatalf("another buyer's refused IP leaked: %+v", out)
	}
	if len(out.NextSteps) < 3 {
		t.Fatalf("not-seen next steps missing: %v", out.NextSteps)
	}
}
