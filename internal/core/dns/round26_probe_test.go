package dns

import (
	"net"
	"net/http"

	miekgdns "github.com/miekg/dns"
	"testing"
)

// Round 26: probe address vetting must reject CGNAT, TEST-NET,
// benchmarking, reserved/broadcast and IPv6 documentation /
// discard / site-local ranges, not only RFC1918/loopback.
func TestRound26PublicProbeIPRanges(t *testing.T) {
	blocked := []string{
		"100.64.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1",
		"203.0.113.1", "240.0.0.1", "255.255.255.255", "0.0.0.1",
		"2001:db8::1", "100::1", "fec0::1", "10.0.0.1", "127.0.0.1",
	}
	for _, s := range blocked {
		if isPublicProbeIP(net.ParseIP(s)) {
			t.Fatalf("%s accepted as public probe address", s)
		}
	}
	for _, s := range []string{"203.0.114.1", "8.8.8.8", "2606:4700:4700::1111"} {
		if !isPublicProbeIP(net.ParseIP(s)) {
			t.Fatalf("%s rejected as public probe address", s)
		}
	}
}

// Round 26: invalidating the probe drops the stored result so a
// Stop/toggle/rebind cannot resurrect fresh ready.
func TestRound26InvalidateTransportProbe(t *testing.T) {
	s := &Server{dohWanted: true, dotWanted: true, running: true}
	s.probe = TransportProbe{DoHOK: true, DoTOK: true, CheckedAt: 1}
	s.invalidateTransportProbe()
	if got := s.TransportProbeState(); got.DoHOK || got.DoTOK || got.CheckedAt != 0 {
		t.Fatalf("probe not invalidated: %+v", got)
	}
}

// Round 27: reconcile calls EnsureTLSListeners every 30s; with
// healthy listeners it must not invalidate the probe verdict
// (live 1.0.76 ready flapped between heartbeats).
func TestRound27EnsureHealthyKeepsProbe(t *testing.T) {
	s := &Server{dohWanted: true, dotWanted: true, running: true}
	s.dotServer = &miekgdns.Server{}
	s.dohServer = &http.Server{}
	s.dotServingGen.Store(s.dotServeGen.Add(1))
	s.dohServingGen.Store(s.dohServeGen.Add(1))
	s.probe = TransportProbe{DoHOK: true, DoTOK: true, CheckedAt: 12345}
	if err := s.EnsureTLSListeners(); err != nil {
		t.Fatal(err)
	}
	if got := s.TransportProbeState(); !got.DoHOK || !got.DoTOK || got.CheckedAt != 12345 {
		t.Fatalf("healthy Ensure invalidated probe: %+v", got)
	}
}
