package nodeagent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// 1.0.38: heartbeat carries the recent query batch + transport
// state; panel DoH/DoT desired state applies on the node; an ACME
// request issues on the node (fake issuer seam) and installs the
// pair for DoH/DoT with expiry reported.
func TestTransportsAndRecentQueries1038(t *testing.T) {
	central := &fakeCentral{joinResp: map[string]any{
		"status": "joined", "node_id": "gw-1", "credential": "gw-credential",
	}}
	srv := httptest.NewServer(central.handler())
	defer srv.Close()
	cfg := labConfig(t, nil)
	agent := newAgent(cfg, &centralClient{baseURL: srv.URL, http: srv.Client()})
	if err := agent.prepare(); err != nil {
		t.Fatal(err)
	}
	defer agent.shutdown()
	central.joinResp["config"] = gatewayConfigV1()
	if err := agent.joinIfNeeded(context.Background(), "join-code-xyz"); err != nil {
		t.Fatal(err)
	}

	// Seed a query log entry in a tenant and build the heartbeat.
	agent.mu.Lock()
	var tenant *tenantRuntime
	for _, tn := range agent.tenants {
		tenant = tn
		break
	}
	agent.mu.Unlock()
	if tenant == nil || tenant.stats == nil {
		t.Fatal("no tenant stats")
	}
	tenant.stats.PushQueryLog(database.QueryLogItem{
		Timestamp: time.Now(), ClientIP: "203.0.113.7",
		AccountName: "Gamer", Protocol: "UDP",
		Domain: "riotgames.com", Action: "PROXY", LatencyMs: 12,
	})
	cred := &Credential{NodeID: "gw-1"}
	hb := agent.buildHeartbeatRequest(cred)
	found := false
	for _, q := range hb.RecentQueries {
		if q.Domain == "riotgames.com" && q.AccountName == "Gamer" {
			found = true
		}
	}
	if !found {
		t.Fatalf("recent queries missing from heartbeat: %+v", hb.RecentQueries)
	}
	if hb.Transports.Available {
		t.Fatal("transports available without certificate")
	}

	// Panel disables DoH: desired state applies (no listener to
	// close without a cert, but no error and state recorded).
	off := false
	agent.mu.Lock()
	agent.applyTransportsLocked(&RemoteTransports{DoHEnabled: &off})
	agent.mu.Unlock()

	// ACME request with a fake issuer installs a real pair.
	certPEM, keyPEM := testPair1038(t)
	agent.acmeIssue = func(domain, email string) ([]byte, []byte, error) {
		if domain != "dns.example.com" {
			t.Errorf("acme domain = %q", domain)
		}
		return certPEM, keyPEM, nil
	}
	agent.mu.Lock()
	agent.applyTransportsLocked(&RemoteTransports{
		ACMEDomain: "dns.example.com", ACMESeq: 1,
	})
	agent.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		agent.mu.Lock()
		status := agent.acmeStatus
		agent.mu.Unlock()
		if strings.HasPrefix(status, "issued:") {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	agent.mu.Lock()
	status, notAfter := agent.acmeStatus, agent.certNotAfter
	agent.mu.Unlock()
	if !strings.HasPrefix(status, "issued:") || notAfter == 0 {
		t.Fatalf("acme status=%q notAfter=%d", status, notAfter)
	}
	if _, err := os.Stat(filepath.Join(cfg.DataDir, "acme.crt")); err != nil {
		t.Fatalf("acme cert not stored: %v", err)
	}
	hb = agent.buildHeartbeatRequest(cred)
	if !hb.Transports.Available || hb.Transports.CertExpiry == 0 {
		t.Fatalf("transport report after ACME: %+v", hb.Transports)
	}
}

func testPair1038(t *testing.T) ([]byte, []byte) {
	return testPair1038For(t, "dns.example.com")
}

func testPair1038For(t *testing.T, domain string) ([]byte, []byte) {
	t.Helper()
	// CA-signed: since 1.0.69 a self-signed issued pair is refused.
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour),
		IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{domain},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}
