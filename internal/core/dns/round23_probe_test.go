package dns

import (
	"context"
	"strings"
	"testing"
	"time"
)

// Round 23 live bug: panel said DoH/DoT ready while the public
// 8443 connection was refused. Bound+serving must not be ready
// without a fresh successful public probe.
func TestRound23TransportsStateRequiresFreshProbe(t *testing.T) {
	s := &Server{dohWanted: true, dotWanted: true, running: true, dohPort: 8443, dotPort: 853}
	s.dohServeGen.Store(1)
	s.dohServingGen.Store(1)
	s.dotServeGen.Store(1)
	s.dotServingGen.Store(1)
	// No certificate: available false regardless.
	if doh, dot, avail := s.TransportsState(); doh || dot || avail {
		t.Fatalf("no-cert state = %v/%v/%v", doh, dot, avail)
	}
	// Fresh failed probe is recorded honestly.
	s.certHostname = "dns.invalid.example"
	probe := s.ProbeTransports(context.Background())
	if probe.DoHOK || probe.DoTOK || probe.Error == "" ||
		!strings.Contains(probe.Error, "853/8443") {
		t.Fatalf("failed probe = %+v", probe)
	}
	if s.probeFreshOK(true) || s.probeFreshOK(false) {
		t.Fatal("failed probe counted fresh-ok")
	}
	// Stale success is not ready either.
	s.probeMu.Lock()
	s.probe = TransportProbe{DoHOK: true, DoTOK: true,
		CheckedAt: time.Now().Add(-10 * time.Minute).Unix()}
	s.probeMu.Unlock()
	if s.probeFreshOK(true) || s.probeFreshOK(false) {
		t.Fatal("stale probe counted fresh-ok")
	}
	s.probeMu.Lock()
	s.probe.CheckedAt = time.Now().Unix()
	s.probeMu.Unlock()
	if !s.probeFreshOK(true) || !s.probeFreshOK(false) {
		t.Fatal("fresh successful probe not accepted")
	}
}

func markProbeOK(s *Server) {
	s.probeMu.Lock()
	s.probe = TransportProbe{DoHOK: true, DoTOK: true, CheckedAt: time.Now().Unix()}
	s.probeMu.Unlock()
}
