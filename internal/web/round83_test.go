package web

// Round-83 regressions (Go/frontend): operator plain-DNS
// status leak, /api/config LDAP leak, inconclusive plain
// probe hold, and the per-account last-plain-query summary
// in the subscription test.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	coredns "whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/database"
	"whiteprivatedns/internal/service"
)

// Bug 1: PlainDNSStatus carried the admin diagnosis (last
// query / last REFUSED source IPs) into the operator view.
func TestRound83OperatorPlainStatusNoSubscriberIPs(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := plainTestGateway(now)

	admin := ws.viewGatewayForRole(gw, now, roleAdmin)
	adminRaw, _ := json.Marshal(admin)
	if !strings.Contains(string(adminRaw), "203.0.113.99") {
		t.Fatal("admin view lost the plain diagnosis")
	}
	for _, role := range []string{roleOperator, roleViewer} {
		view := ws.viewGatewayForRole(gw, now, role)
		raw, _ := json.Marshal(view)
		for _, leak := range []string{"203.0.113.10", "203.0.113.99"} {
			if strings.Contains(string(raw), leak) {
				t.Fatalf("%s view leaked subscriber IP %s: %s",
					role, leak, raw)
			}
		}
		if view.PlainDNSStatus == "" {
			t.Fatalf("%s view lost the plain verdict text", role)
		}
	}
}

// Bug 2: /api/config cleared only LDAP BindDN/ServerURL for
// non-admins; BaseDN/UserAttr/LoginMode/Enabled leaked.
func TestRound83ConfigLDAPWithheldFromNonAdmin(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	h := ws.buildAdminHandler()
	ws.authSettings = &database.AuthSettings{
		LDAPEnabled:   true,
		LDAPServerURL: "ldaps://ldap.example:636",
		LDAPBindDN:    "cn=bind,dc=example",
		LDAPBaseDN:    "ou=people,dc=example",
		LDAPUserAttr:  "sAMAccountName",
		LDAPLoginMode: "both",
	}
	for _, tc := range []struct{ user, role string }{
		{"view83", roleViewer},
		{"op83", roleOperator},
	} {
		tok := ws.sessions.CreateFor(service.SessionIdentity{
			Username: tc.user, Role: tc.role})
		w := mtReq(t, h, http.MethodGet, "/api/config", "", tok)
		if w.Code != http.StatusOK {
			t.Fatalf("%s config = %d %s", tc.role, w.Code, w.Body.String())
		}
		body := w.Body.String()
		for _, leak := range []string{
			"ldap.example", "cn=bind", "ou=people",
			"sAMAccountName", `"ldap_login_mode":"both"`,
			`"ldap_enabled":true`,
		} {
			if strings.Contains(body, leak) {
				t.Fatalf("%s config leaked %q: %s", tc.role, leak, body)
			}
		}
		if !strings.Contains(body, `"ldap_login_mode":"local"`) {
			t.Fatalf("%s config LDAP not neutralised: %s", tc.role, body)
		}
	}
	adminTok := ws.sessions.CreateFor(service.SessionIdentity{
		Username: ws.primaryUsername(), Role: roleAdmin, Primary: true})
	w := mtReq(t, h, http.MethodGet, "/api/config", "", adminTok)
	if w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), "ou=people,dc=example") {
		t.Fatalf("admin config = %d %s", w.Code, w.Body.String())
	}
}

// Bug 3: inconclusive rounds (panel egress blocked) dropped
// a verified plain verdict on the third round (~3 minutes).
// With a fresh heartbeat and both listeners up the verdict
// now holds with the cannot-verify warning; losing the
// heartbeat/listener evidence or three definite failures
// still drops it.
func TestRound83InconclusiveHoldPlainVerdict(t *testing.T) {
	now := time.Now().Unix()
	gw := plainTestGateway(now)
	ok := coredns.PlainDNSProbe{
		UDPOK: true, TCPOK: true, UDPRcode: "REFUSED",
		TCPRcode: "REFUSED", CheckedAt: now}
	applyPlainProbeVerdict(gw, ok, "45.33.20.9")

	for i := 1; i <= 5; i++ {
		gw.LastHeartbeatAt = now + int64(i*60)
		applyPlainProbeVerdict(gw, coredns.PlainDNSProbe{
			UDPInconclusive: true, TCPInconclusive: true,
			CheckedAt: now + int64(i*60), Error: "egress blocked",
		}, "45.33.20.9")
		verified, inconclusive, status := plainDNSVerdict(gw, now+int64(i*60))
		if !verified || !inconclusive ||
			!strings.Contains(status, "هشدار") ||
			!strings.Contains(status, "قابل راستی‌آزمایی نیست") {
			t.Fatalf("inconclusive round %d: verified=%t inconclusive=%t %q",
				i, verified, inconclusive, status)
		}
	}

	// Definite failures still drop it through hysteresis.
	for i := 1; i <= 3; i++ {
		gw.LastHeartbeatAt = now + 400 + int64(i*60)
		applyPlainProbeVerdict(gw, coredns.PlainDNSProbe{
			CheckedAt: now + 400 + int64(i*60), Error: "timeout",
		}, "45.33.20.9")
	}
	if verified, _, _ := plainDNSVerdict(gw, now+580); verified {
		t.Fatal("three definite failures kept the held verdict")
	}

	// Listener down: an inconclusive round must not hold.
	gw2 := plainTestGateway(now)
	applyPlainProbeVerdict(gw2, ok, "45.33.20.9")
	rep, _ := gatewayPlainReport(gw2)
	rep.UDPListening = false
	raw, _ := json.Marshal(rep)
	gw2.PlainDNSJSON = string(raw)
	gw2.LastHeartbeatAt = now + 60
	applyPlainProbeVerdict(gw2, coredns.PlainDNSProbe{
		UDPInconclusive: true, TCPInconclusive: true,
		CheckedAt: now + 60, Error: "egress blocked",
	}, "45.33.20.9")
	if verified, _, status := plainDNSVerdict(gw2, now+60); verified ||
		!strings.Contains(status, "UDP") {
		t.Fatalf("listener down kept verified: %t %q", verified, status)
	}

	// Heartbeat gone: the hold evidence is gone with it.
	gw3 := plainTestGateway(now)
	applyPlainProbeVerdict(gw3, ok, "45.33.20.9")
	gw3.LastHeartbeatAt = now - 3600
	applyPlainProbeVerdict(gw3, coredns.PlainDNSProbe{
		UDPInconclusive: true, TCPInconclusive: true,
		CheckedAt: now + 60, Error: "egress blocked",
	}, "45.33.20.9")
	if verified, inconclusive, _ := plainDNSVerdict(gw3, now+60); verified ||
		!inconclusive {
		t.Fatalf("stale heartbeat kept verified: %t %t", verified, inconclusive)
	}
}

// Bug 9: the subscription test reads the per-account
// last-plain-query summary from client usage, so a busy
// gateway's 50-row recent batch cannot evict the sighting.
func TestRound83DNSTestUsesPlainSummary(t *testing.T) {
	ws, db, cleanup := setupTestWebServer(t)
	defer cleanup()
	now := time.Now().Unix()
	gw := plainTestGateway(now)
	gw.RecentQueriesJSON = "" // batch evicted the buyer entirely
	if err := db.SaveGateway(*gw); err != nil {
		t.Fatal(err)
	}
	if err := db.SaveLogicalNode(database.LogicalNode{
		ID: "node-plain", GatewayID: gw.ID, TenantID: "t1",
		Name: "plain", Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	client := &database.Client{
		Name: "buyer", NodeID: "node-plain",
		AllowedIPs:             []string{"192.0.2.55"},
		LastPlainQueryAt:       now - 120,
		LastPlainQueryProtocol: "UDP",
		LastPlainQueryAction:   "PROXY",
		LastPlainQueryIP:       "192.0.2.55",
	}
	out := ws.dnsTestForClient(client, "192.0.2.55", privateDNSContract{})
	if !out.Seen || out.Protocol != "UDP" || out.LastAction != "PROXY" ||
		out.SourceIP != "192.0.2.55" {
		t.Fatalf("plain summary not used: %+v", out)
	}
	// A summary whose source is not this buyer's address is
	// never attributed to them.
	client.LastPlainQueryIP = "203.0.113.7"
	out = ws.dnsTestForClient(client, "192.0.2.55", privateDNSContract{})
	if out.Seen || out.SourceIP == "203.0.113.7" {
		t.Fatalf("foreign plain summary attributed: %+v", out)
	}
}
