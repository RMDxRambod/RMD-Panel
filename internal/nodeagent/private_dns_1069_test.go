package nodeagent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// 1.0.69: node transport certificates validate expiry/coverage;
// ready is reported only with a valid pair; DoH CORS is limited
// to the node's own portal origin.

func testLeaf(t *testing.T, dnsName string, notAfter time.Time, caSigned bool) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: dnsName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		DNSNames: []string{dnsName},
	}
	parent := tmpl
	signer := key
	if caSigned {
		caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		caTmpl := &x509.Certificate{
			SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
			IsCA: true, KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true,
		}
		caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		parent, err = x509.ParseCertificate(caDER)
		if err != nil {
			t.Fatal(err)
		}
		signer = caKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return leaf
}

func TestTransportCertStatus1069(t *testing.T) {
	valid := testLeaf(t, "dot.node.ir", time.Now().Add(24*time.Hour), true)
	if got := transportCertStatus(valid, "dot.node.ir"); got != "valid" {
		t.Fatalf("valid = %s", got)
	}
	if got := transportCertStatus(valid, "other.node.ir"); got != "not_covering" {
		t.Fatalf("non-covering = %s", got)
	}
	expired := testLeaf(t, "dot.node.ir", time.Now().Add(-time.Hour), true)
	if got := transportCertStatus(expired, "dot.node.ir"); got != "expired" {
		t.Fatalf("expired = %s", got)
	}
	selfSigned := testLeaf(t, "dot.node.ir", time.Now().Add(24*time.Hour), false)
	if got := transportCertStatus(selfSigned, "dot.node.ir"); got != "self_signed" {
		t.Fatalf("self-signed = %s", got)
	}
}

func TestTransportReportExpiredNotReady1069(t *testing.T) {
	a := &Agent{certNotAfter: time.Now().Add(-time.Hour).Unix()}
	rep := a.transportReportLocked()
	if rep.Available || rep.DoHRunning || rep.DoTRunning {
		t.Fatalf("expired cert reported ready: %+v", rep)
	}
}

func TestNodeDoHCORSOnlyPortalOrigin1069(t *testing.T) {
	a := &Agent{cfg: &InstanceConfig{Domain: "node.panel.ir"}}
	h := &dohHandler{gateway: &gatewayDNSHandler{agent: a}}

	req := httptest.NewRequest(http.MethodOptions, "/dns-query", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("foreign origin preflight = %d ACAO=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}

	req = httptest.NewRequest(http.MethodOptions, "/dns-query", nil)
	req.Header.Set("Origin", "https://node.panel.ir")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://node.panel.ir" {
		t.Fatalf("portal origin preflight = %d ACAO=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
}
