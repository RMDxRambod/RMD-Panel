package dns

import (
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"
)

// fakeCertSource is a hot-swap holder like the web panel's.
type fakeCertSource struct {
	mu   sync.RWMutex
	cert *tls.Certificate
}

func (f *fakeCertSource) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.cert, nil
}
func (f *fakeCertSource) swap(c *tls.Certificate) {
	f.mu.Lock()
	f.cert = c
	f.mu.Unlock()
}

// 1.0.69: with no valid certificate at boot the DoT/DoH listeners
// defer instead of occupying 853/8443; publishing the first valid
// pair binds them without a restart, and they report ready only
// then.
func TestTransportsDeferUntilValidCertPublished(t *testing.T) {
	holder := &fakeCertSource{}
	cfg := &tls.Config{GetCertificate: holder.GetCertificate, MinVersion: tls.VersionTLS12}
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
		s = NewServer(stubHandler{}, cfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}), "127.0.0.1", dnsPort, dotPort, dohPort)
		s.SetTransportHostname("localhost")
		if err := s.Start(); err == nil {
			break
		}
		if attempt > 20 {
			t.Fatal("could not start server")
		}
	}
	defer s.Stop()

	if doh, dot, avail := s.TransportsState(); doh || dot || avail {
		t.Fatalf("no cert: doh=%v dot=%v avail=%v, want all false", doh, dot, avail)
	}
	// Ports must be free (deferred, not bound with a bad handshake).
	for _, port := range []int{dotPort, dohPort} {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
		if err != nil {
			t.Fatalf("port %d occupied while deferred: %v", port, err)
		}
		_ = ln.Close()
	}

	// Publish the first valid pair: Ensure binds both, no restart.
	valid := selfSignedTLS(t) // CA-signed localhost pair (see helper)
	holder.swap(&valid.Certificates[0])
	if err := s.EnsureTLSListeners(); err != nil {
		t.Fatalf("EnsureTLSListeners: %v", err)
	}
	markProbeOK(s)
	deadline := time.Now().Add(2 * time.Second)
	for {
		doh, dot, avail := s.TransportsState()
		if doh && dot && avail {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after publish: doh=%v dot=%v avail=%v", doh, dot, avail)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if status := s.TransportCertStatus(); status != "valid" {
		t.Fatalf("cert status = %s", status)
	}
	// A real TLS handshake to DoT presents the published pair.
	conn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(dotPort)),
		&tls.Config{InsecureSkipVerify: true, NextProtos: []string{"dot"}}) //nolint:gosec // test
	if err != nil {
		t.Fatalf("DoT dial after publish: %v", err)
	}
	_ = conn.Close()
}
