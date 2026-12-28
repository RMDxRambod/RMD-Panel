package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// 1.0.69 regression: one Private DNS contract for the portal
// HTML, handleSubDataAPI and dohURL; hostname only with a valid
// certificate + ready listener; dot_domain respected; no master
// leak to a reseller buyer; honest DNS connection test.

func seedReadyTransport(t *testing.T, ws *WebServer, host string) {
	t.Helper()
	certPath, keyPath, _ := writeTestChainPair(t, host)
	holder := newCertHolder(nil)
	if err := holder.LoadValidated(certPath, keyPath, host); err != nil {
		t.Fatalf("LoadValidated(%s): %v", host, err)
	}
	if ws.tlsSettings != nil && ws.tlsSettings.GetDoTDomain() == host {
		ws.dotCertHolder = holder
	} else {
		ws.SetCertHolder(holder)
	}
	ws.SetTransportHooks(func() (bool, bool, bool) { return true, true, true }, func(string) error { return nil })
	// Round 29: the internal probe verdict names the probed
	// hostname; only that name may read ready.
	ws.SetTransportProbeHook(func() InternalProbeState {
		return InternalProbeState{Hostname: host, DoTOK: true, DoHOK: true, CheckedAt: time.Now().Unix()}
	})
}

func TestPrivateDNSContractReadyAndNotReady(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.rmd.ir"
	ws.settings.PublicIP = "203.0.113.9"

	// No certificate: nothing advertised, status says why.
	c := ws.privateDNSForClient(nil)
	if c.Hostname != "" || c.Ready || c.DoHURL != "" || c.CertStatus != "missing" {
		t.Fatalf("no-cert contract = %+v", c)
	}
	// Valid cert but listener down: still nothing advertised.
	seedReadyTransport(t, ws, "panel.rmd.ir")
	ws.SetTransportHooks(func() (bool, bool, bool) { return false, false, true }, func(string) error { return nil })
	c = ws.privateDNSForClient(nil)
	if c.Hostname != "" || c.Ready || c.CertStatus != "listener_down" {
		t.Fatalf("listener-down contract = %+v", c)
	}
	// Valid cert + ready listeners: hostname + DoH :8443.
	ws.SetTransportHooks(func() (bool, bool, bool) { return true, true, true }, func(string) error { return nil })
	c = ws.privateDNSForClient(nil)
	if c.Hostname != "panel.rmd.ir" || !c.Ready || !c.DoTReady || !c.DoHReady ||
		c.DoHURL != "https://panel.rmd.ir:8443/dns-query" || c.CertStatus != "valid" {
		t.Fatalf("ready contract = %+v", c)
	}
	if ws.dohURL() != c.DoHURL {
		t.Fatalf("dohURL %q != contract %q", ws.dohURL(), c.DoHURL)
	}
}

func TestPrivateDNSContractDotDomainWins(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.rmd.ir"
	if err := ws.tlsSettings.SetDoTDomain("dot.rmd.ir", func(s *database.TLSSettings) error {
		return ws.db.SetSetting("tls", s)
	}); err != nil {
		t.Fatal(err)
	}
	seedReadyTransport(t, ws, "dot.rmd.ir")
	c := ws.privateDNSForClient(nil)
	if c.Hostname != "dot.rmd.ir" || c.DoHURL != "https://dot.rmd.ir:8443/dns-query" {
		t.Fatalf("dot_domain contract = %+v", c)
	}
}

func TestPrivateDNSResellerBuyerNeverSeesMaster(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.rmd.ir"
	seedReadyTransport(t, ws, "panel.rmd.ir")
	client := &database.Client{Name: "buyer", OwnerResellerID: "reseller-1"}
	c := ws.privateDNSForClient(client)
	if c.Hostname != "" || c.DoHURL != "" || strings.Contains(c.Hostname+c.DoHURL, "panel.rmd.ir") {
		t.Fatalf("master leaked to reseller buyer: %+v", c)
	}
	if got := ws.dohURLForClient(client); got != "" {
		t.Fatalf("dohURLForClient leaked %q", got)
	}
}

func TestPortalPrivateDNSAndDNSTest1069(t *testing.T) {
	ws, _, cleanup := setupTestWebServer(t)
	defer cleanup()
	ws.tlsSettings.Domain = "panel.rmd.ir"
	ws.settings.PublicIP = "203.0.113.9"
	seedReadyTransport(t, ws, "panel.rmd.ir")
	client, err := ws.clients.CreateClient("buyer1069", 30, "")
	if err != nil {
		t.Fatal(err)
	}
	// A query seen from the detected IP over DoT.
	ws.stats.PushQueryLog(database.QueryLogItem{
		Timestamp: time.Now().Add(-time.Minute), ClientIP: "198.51.100.7",
		AccountName: "buyer1069", Protocol: "DoT", Domain: "game.example",
	})

	req := httptest.NewRequest(http.MethodGet, "/sub/"+client.Token+"?lang=fa", nil)
	req.RemoteAddr = "198.51.100.7:5555"
	rec := httptest.NewRecorder()
	ws.buildAdminHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("portal = %d", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{
		"نام میزبان Private DNS", "panel.rmd.ir", "تست اتصال DNS",
		"دیتای سیم‌کارت", "وای‌فای", "DNS Changer", "IPv6",
		"آخرین کوئری شما به این سرور رسیده است", "DoT",
		"https://panel.rmd.ir:8443/dns-query",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("portal missing %q", want)
		}
	}

	req = httptest.NewRequest(http.MethodGet, "/api/sub/"+client.Token, nil)
	req.RemoteAddr = "198.51.100.7:5555"
	rec = httptest.NewRecorder()
	ws.buildAdminHandler().ServeHTTP(rec, req)
	body = rec.Body.String()
	for _, want := range []string{
		`"private_dns_hostname":"panel.rmd.ir"`, `"private_dns_ready":true`,
		`"private_dns_cert_status":"valid"`, `"dot_ready":true`, `"doh_ready":true`,
		`"dns_test":{`, `"seen":true`, `"protocol":"DoT"`,
		`"scope":"last_query_only"`, `"doh_url":"https://panel.rmd.ir:8443/dns-query"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("api missing %s in %s", want, body)
		}
	}
}
