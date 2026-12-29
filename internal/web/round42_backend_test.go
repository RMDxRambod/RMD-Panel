package web

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Round 42 panel side: the external probe verifies the public
// record against the gateway's full proven-IP set (never guide
// values), the verdict guard re-checks that set, the structured
// listener heartbeat state is stored sanitized, and Secondary
// DNS delivery stays empty.

func TestRound42ProvenIPsForPublicRecordVerification(t *testing.T) {
	gw := &database.Gateway{
		LastReportedIP:          "206.1.98.26",
		ServerIP:                "206.1.98.26", // duplicate
		LastReportedSecondaryIP: "45.33.20.9",
		GuidePrimary:            "45.33.20.10",
		GuidePublicIP:           "45.33.20.11",
		GuideSecondary:          "45.33.20.12",
	}
	got := externalProbeProvenIPs(gw)
	if len(got) != 2 || got[0] != "206.1.98.26" || got[1] != "45.33.20.9" {
		t.Fatalf("proven IPs = %v", got)
	}
	// Non-public candidates never enter the proven set.
	gw2 := &database.Gateway{
		LastReportedIP: "10.10.34.35", ServerIP: "100.64.1.1",
		LastReportedSecondaryIP: "203.0.113.5",
	}
	if got := externalProbeProvenIPs(gw2); len(got) != 0 {
		t.Fatalf("non-public proven IPs = %v", got)
	}
	// Guard: every proven address must still be proven when
	// the verdict lands.
	if !externalProbeProvenStillProven(gw, got) {
		t.Fatal("proven set rejected by its own guard")
	}
	moved := &database.Gateway{LastReportedIP: "206.1.98.26"}
	if externalProbeProvenStillProven(moved, got) {
		t.Fatal("stale proven set accepted after gateway moved")
	}
	if !externalProbeProvenStillProven(moved, nil) {
		t.Fatal("empty proven set must pass the guard")
	}
}

func TestRound42HeartbeatListenersStoredAndSecondaryEmpty(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := database.Gateway{ID: "gw-r42", Name: "gw-r42", Enabled: true,
		ApprovalStatus: database.GatewayApproved,
		ServerIP:       "206.1.98.26", ConfigVersion: 1,
		CreatedAt: now, UpdatedAt: now}
	if err := db.SaveGateway(gw); err != nil {
		t.Fatal(err)
	}
	rep := &nodeReport{State: "serving", PublicIP: "206.1.98.26",
		SecondaryPublicIP: "45.33.20.9"}
	rep.Health.State = "serving"
	rep.Transports.Hostname = "dns.my-dns.cc.cd"
	rep.Transports.DoTRunning = true
	rep.Transports.Available = true
	rep.Transports.CertExpiry = now + 86400
	rep.Transports.Listeners = []nodeTransportListener{
		{Transport: "DoT", Wanted: true, Serving: true, State: "serving",
			Port: 853, BindAddress: "10.0.0.5:853",
			BindAddresses:   []string{"10.0.0.5:853", "206.1.98.26:853"},
			IntendedAddress: "10.0.0.5:853",
			CertHostname:    "dns.my-dns.cc.cd", CertStatus: "valid"},
		{Transport: "DoH", Wanted: true, State: "bind_failed",
			Port: 8443, IntendedAddress: "10.0.0.5:8443",
			CertHostname: "dns.my-dns.cc.cd", CertStatus: "valid",
			BindError: "DoH listener could not bind 10.0.0.5:8443: address already in use"},
	}
	g := gw
	if err := ws.recordGatewayReport(&g, rep, now); err != nil {
		t.Fatal(err)
	}
	stored, err := db.GetGateway("gw-r42")
	if err != nil || stored == nil {
		t.Fatalf("stored gateway: %v", err)
	}
	var listeners []nodeTransportListener
	if err := json.Unmarshal([]byte(stored.TransportListenersJSON),
		&listeners); err != nil {
		t.Fatalf("stored listeners not JSON: %v (%q)", err,
			stored.TransportListenersJSON)
	}
	if len(listeners) != 2 || listeners[0].BindAddress != "10.0.0.5:853" ||
		listeners[1].State != "bind_failed" ||
		!strings.Contains(listeners[1].BindError, "could not bind") {
		t.Fatalf("stored listeners wrong: %+v", listeners)
	}
	// Admin view carries the diagnosis; a non-admin view does
	// not, and Secondary stays empty in both.
	admin := ws.viewGatewayForRole(stored, now, roleAdmin)
	if admin.TransportListenersJSON == "" {
		t.Fatal("admin view lost listener diagnosis")
	}
	if admin.DNSSecondary != "" {
		t.Fatalf("secondary delivered: %q", admin.DNSSecondary)
	}
	operator := ws.viewGatewayForRole(stored, now, "operator")
	if operator.TransportListenersJSON != "" {
		t.Fatal("non-admin view leaked listener diagnosis")
	}
	if operator.DNSSecondary != "" {
		t.Fatalf("secondary delivered to operator: %q", operator.DNSSecondary)
	}
	// An older node omitting listeners clears the stored state
	// instead of leaving a stale bind address behind.
	rep2 := &nodeReport{State: "serving", PublicIP: "206.1.98.26"}
	rep2.Health.State = "serving"
	g2 := *stored
	if err := ws.recordGatewayReport(&g2, rep2, now+60); err != nil {
		t.Fatal(err)
	}
	stored2, _ := db.GetGateway("gw-r42")
	if stored2.TransportListenersJSON != "" {
		t.Fatalf("stale listeners kept: %q", stored2.TransportListenersJSON)
	}
}

func TestRound42SanitizeListenersCaps(t *testing.T) {
	rep := &nodeReport{}
	for i := 0; i < 10; i++ {
		rep.Transports.Listeners = append(rep.Transports.Listeners,
			nodeTransportListener{
				Transport:       strings.Repeat("x", 100),
				DeferReason:     strings.Repeat("y", 5000),
				BindAddresses:   make([]string, 20),
				ExtraBindErrors: make([]string, 20),
			})
	}
	sanitizeNodeReport(rep)
	if len(rep.Transports.Listeners) != 4 {
		t.Fatalf("listeners not capped: %d", len(rep.Transports.Listeners))
	}
	l := rep.Transports.Listeners[0]
	if len(l.Transport) > 16 || len(l.DeferReason) > nodeReportErrorCap ||
		len(l.BindAddresses) > 8 || len(l.ExtraBindErrors) > 8 {
		t.Fatalf("listener fields not capped: %+v", l)
	}
}
