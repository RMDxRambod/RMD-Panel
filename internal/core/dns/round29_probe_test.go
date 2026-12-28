package dns

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Round 29: hysteresis (2 network failures held, 3rd drops,
// hard failure drops at once, success/inconclusive resets),
// sensitive-port SSRF guard, completed non-public IPv6 ranges.

func TestRound29MergeProbeHysteresis(t *testing.T) {
	prev := TransportProbe{Hostname: "dns.node.example", DoTOK: true, DoHOK: true}
	netFail := TransportProbe{Hostname: "dns.node.example",
		DoTNetworkFailure: true, DoHNetworkFailure: true}
	// Failures 1 and 2 hold the positive verdict.
	for i := 1; i <= 2; i++ {
		got := mergeProbeHysteresis(prev, netFail, true, true)
		if !got.DoTOK || !got.DoHOK || got.DoTFailStreak != i || got.DoHFailStreak != i {
			t.Fatalf("network failure %d did not hold verdict: %+v", i, got)
		}
		prev = got
	}
	// The 3rd consecutive network failure drops it.
	got := mergeProbeHysteresis(prev, netFail, true, true)
	if got.DoTOK || got.DoHOK || got.DoTFailStreak != 3 {
		t.Fatalf("3rd network failure kept verdict: %+v", got)
	}
	// Success resets the streak.
	prev = TransportProbe{Hostname: "dns.node.example", DoTOK: true, DoTFailStreak: 2}
	got = mergeProbeHysteresis(prev,
		TransportProbe{Hostname: "dns.node.example", DoTOK: true}, true, false)
	if !got.DoTOK || got.DoTFailStreak != 0 {
		t.Fatalf("success did not reset streak: %+v", got)
	}
	// Inconclusive resets the streak and stays positive.
	got = mergeProbeHysteresis(prev,
		TransportProbe{Hostname: "dns.node.example", DoTInconclusive: true}, true, false)
	if !got.DoTInconclusive || got.DoTFailStreak != 0 {
		t.Fatalf("inconclusive did not reset streak: %+v", got)
	}
	// Hard failure drops immediately, streak exhausted.
	got = mergeProbeHysteresis(prev,
		TransportProbe{Hostname: "dns.node.example"}, true, false)
	if got.DoTOK || got.DoTFailStreak != 0 {
		t.Fatalf("hard failure held verdict: %+v", got)
	}
	// Network failure with no positive verdict: nothing held.
	got = mergeProbeHysteresis(TransportProbe{Hostname: "dns.node.example"},
		TransportProbe{Hostname: "dns.node.example", DoTNetworkFailure: true}, true, false)
	if got.DoTOK || got.DoTFailStreak != 0 {
		t.Fatalf("network failure invented a verdict: %+v", got)
	}
	// A verdict for another hostname holds nothing.
	got = mergeProbeHysteresis(
		TransportProbe{Hostname: "dns.old.example", DoTOK: true},
		TransportProbe{Hostname: "dns.node.example", DoTNetworkFailure: true}, true, false)
	if got.DoTOK {
		t.Fatalf("other hostname's verdict held: %+v", got)
	}
	// Unwanted transport is cleared, not held.
	got = mergeProbeHysteresis(prev, netFail, false, true)
	if got.DoTOK || got.DoTFailStreak != 0 {
		t.Fatalf("unwanted transport kept verdict: %+v", got)
	}
}

func TestRound29InternalProbeHysteresisSequence(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	var legErr error
	fake := func(ctx context.Context, host string, port int) error { return legErr }
	setProbeLegs(fake, fake)
	s := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "dns.node.example", dohPort: 8443, dotPort: 853}
	legErr = nil
	if p := s.ProbeTransports(context.Background()); !p.DoTOK || !p.DoHOK {
		t.Fatalf("initial probe not ok: %+v", p)
	}
	legErr = dialErr()
	for i := 1; i <= 2; i++ {
		if p := s.ProbeTransports(context.Background()); !p.DoTOK || !p.DoHOK {
			t.Fatalf("network failure %d flapped internal ready: %+v", i, p)
		}
	}
	if p := s.ProbeTransports(context.Background()); p.DoTOK || p.DoHOK {
		t.Fatalf("3rd network failure kept internal ready: %+v", p)
	}
	// Recover, then a TLS failure drops at once.
	legErr = nil
	_ = s.ProbeTransports(context.Background())
	legErr = stageErr(probeStageTLS, errors.New("tls: bad certificate"))
	if p := s.ProbeTransports(context.Background()); p.DoTOK || p.DoHOK {
		t.Fatalf("TLS failure held internal ready: %+v", p)
	}
	if got := s.TransportProbeState(); got.Hostname != "dns.node.example" {
		t.Fatalf("probed hostname not recorded: %+v", got)
	}
}

func TestRound29ExternalNetworkClassification(t *testing.T) {
	// Dial failure + healthy control = conclusive NETWORK
	// failure (hysteresis-eligible), not inconclusive.
	stubProbeLegs(t, dialErr(), nil)
	p := ProbeTransportsExternal(context.Background(), "dns.node.example", 853, 8443)
	if !p.DoTNetworkFailure || !p.DoHNetworkFailure || p.DoTInconclusive || p.DoHInconclusive {
		t.Fatalf("conclusive dial failure misclassified: %+v", p)
	}
	// TLS failure = hard, never network.
	stubProbeLegs(t, stageErr(probeStageTLS, errors.New("tls: bad certificate")), nil)
	p = ProbeTransportsExternal(context.Background(), "dns.node.example", 853, 8443)
	if p.DoTNetworkFailure || p.DoHNetworkFailure {
		t.Fatalf("TLS failure read as network failure: %+v", p)
	}
	// Resolve failure = hard (DNS), never network.
	stubProbeLegs(t, stageErr(probeStageResolve, errors.New("no such host")), nil)
	p = ProbeTransportsExternal(context.Background(), "dns.node.example", 853, 0)
	if p.DoTNetworkFailure {
		t.Fatalf("resolve failure read as network failure: %+v", p)
	}
}

func TestRound29SensitiveProbePortsRefused(t *testing.T) {
	calls := stubProbeLegs(t, nil, nil)
	for _, port := range []int{22, 23, 25, 53, 80, 445, 3306, 3389, 5432, 6379, 27017, 1023} {
		p := ProbeTransportsExternal(context.Background(), "dns.node.example", port, port)
		if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
			p.DoTNetworkFailure || p.DoHNetworkFailure {
			t.Fatalf("sensitive port %d not hard-refused: %+v", port, p)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("sensitive port was dialed: %v", *calls)
	}
	// Standard and registered custom ports stay allowed.
	for _, port := range []int{443, 853, 8443, 8853, 9443} {
		if !probePortAllowed(port) {
			t.Fatalf("port %d should be allowed", port)
		}
	}
}

func TestRound29PublicProbeIPRanges(t *testing.T) {
	rejected := []string{
		"64:ff9b::a9fe:a9fe", // NAT64 embedding 169.254.x
		"64:ff9b:1::1",       // local-use NAT64
		"2001::1",            // Teredo
		"2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2002:0a00:0001::1", // 6to4 embedding 10.0.0.1
		"2001:20::1",        // ORCHIDv2
		"2001:10::1",        // ORCHID (deprecated)
		"fec0::1",           // site-local
		"feff::1",
		"2001:2::1", // benchmarking
		"5f00::1",   // SRv6
		"::ffff:10.0.0.1",
		"::ffff:192.168.1.1",
	}
	for _, s := range rejected {
		if isPublicProbeIP(net.ParseIP(s)) {
			t.Errorf("isPublicProbeIP(%s) = true, want false", s)
		}
	}
	accepted := []string{"2606:4700:4700::1111", "2001:4860:4860::8888", "91.198.174.2"}
	for _, s := range accepted {
		if !isPublicProbeIP(net.ParseIP(s)) {
			t.Errorf("isPublicProbeIP(%s) = false, want true", s)
		}
	}
}
