package dns

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

type stubHandler struct{}

func (stubHandler) ServeDNS(w mdns.ResponseWriter, r *mdns.Msg) {
	m := new(mdns.Msg)
	m.SetReply(r)
	_ = w.WriteMsg(m)
}
func (stubHandler) ServeWithProto(string) mdns.Handler { return stubHandler{} }

// selfSignedTLS now returns a CA-signed pair: since 1.0.69 a
// self-signed certificate is never reported transport-ready.
func selfSignedTLS(t *testing.T) *tls.Config {
	t.Helper()
	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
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
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// 1.0.38: DoH/DoT can be switched independently from the panel;
// disabling frees only that port, plain DNS keeps serving, and
// enabling on a busy port errors instead of pretending.
func TestTransportToggle1038(t *testing.T) {
	// freePort closes its probe listener, so three calls can hand
	// back the same port and a parallel test can grab one between
	// probe and bind; retry StartStrict on fresh distinct ports.
	var s *Server
	var dnsPort, dotPort, dohPort int
	for attempt := 0; ; attempt++ {
		seen := map[int]bool{}
		next := func() int {
			for {
				p := freePort(t)
				if !seen[p] {
					seen[p] = true
					return p
				}
			}
		}
		dnsPort, dotPort, dohPort = next(), next(), next()
		s = NewServer(stubHandler{}, selfSignedTLS(t),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
			"127.0.0.1", dnsPort, dotPort, dohPort)
		err := s.StartStrict()
		if err == nil {
			break
		}
		s.Stop()
		if attempt >= 4 {
			t.Fatal(err)
		}
	}
	defer s.Stop()
	s.SetTransportHostname("localhost")
	markProbeOK(s)
	doh, dot, avail := s.TransportsState()
	if !doh || !dot || !avail {
		t.Fatalf("initial transports doh=%v dot=%v avail=%v", doh, dot, avail)
	}
	if err := s.SetDoHEnabled(false); err != nil {
		t.Fatal(err)
	}
	doh, dot, _ = s.TransportsState()
	if doh || !dot {
		t.Fatalf("after DoH off: doh=%v dot=%v", doh, dot)
	}
	probe, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dohPort)))
	if err != nil {
		t.Fatalf("DoH port not freed: %v", err)
	}
	// Enabling while busy must error.
	if err := s.SetDoHEnabled(true); err == nil {
		t.Fatal("enable DoH on busy port succeeded")
	}
	_ = probe.Close()
	if err := s.SetDoHEnabled(true); err != nil {
		t.Fatal(err)
	}
	markProbeOK(s)
	if err := s.SetDoTEnabled(false); err != nil {
		t.Fatal(err)
	}
	doh, dot, _ = s.TransportsState()
	if !doh || dot {
		t.Fatalf("after DoT off: doh=%v dot=%v", doh, dot)
	}
	if !s.Running() {
		t.Fatal("plain DNS stopped by transport toggle")
	}
}
