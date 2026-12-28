package dns

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"
)

// Round 34 DoT audit: resolver-failure vs split-horizon
// classification, custom-port control, DoH :443 fallback, and
// the internal local leg behind a tainted resolver.

func TestRound34ExternalResolverFailureIsNetworkNotHard(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	controlCalled := false
	setProbeLegs(
		func(_ context.Context, host string, _ int) error {
			if host == "dns.google" {
				controlCalled = true
				return nil
			}
			return stageErr(probeStageResolve,
				errors.New("resolver failed for dns.node.example: no such host"))
		},
		func(_ context.Context, host string, _ int) error {
			if host == "cloudflare-dns.com" {
				controlCalled = true
				return nil
			}
			return stageErr(probeStageResolve,
				errors.New("resolver failed for dns.node.example: no such host"))
		},
	)
	p := ProbeTransportsExternal(context.Background(),
		"dns.node.example", 853, 8443)
	if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive {
		t.Fatalf("resolver failure read ok/inconclusive: %+v", p)
	}
	if !p.DoTNetworkFailure || !p.DoHNetworkFailure {
		t.Fatalf("resolver failure not hysteresis-eligible: %+v", p)
	}
	if controlCalled {
		t.Fatal("control leg ran through the same broken resolver")
	}
}

func TestRound34ExternalSplitHorizonNoFallbackIsInconclusive(t *testing.T) {
	oldLookup := getProbeLookupIP()
	t.Cleanup(func() { setProbeLookupIP(oldLookup) })
	setProbeLookupIP(func(_ context.Context, _ string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.10.34.35")}, nil
	})
	// Real legs, no fallback: the tainted answer is refused
	// with a diagnosis naming the panel resolver and the next
	// step, and the verdict is inconclusive (the panel's own
	// resolver is at fault, not proven node breakage); ready
	// may only light on a fresh internal probe with warning.
	p := ProbeTransportsExternal(context.Background(),
		"dns.my-dns.cc.cd", 853, 8443)
	if p.DoTOK || p.DoHOK || !p.DoTInconclusive || !p.DoHInconclusive {
		t.Fatalf("split-horizon verdict wrong: %+v", p)
	}
	for _, want := range []string{
		"refusing non-public probe address 10.10.34.35",
		"split-horizon", "Next step",
		"NOT proven broken",
	} {
		if !strings.Contains(p.Error, want) {
			t.Fatalf("error %q missing %q", p.Error, want)
		}
	}
}

func TestRound34ExternalCustomDoTPortNoFakeControl(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	controlCalled := false
	setProbeLegs(
		func(_ context.Context, host string, _ int) error {
			if host == "dns.google" {
				controlCalled = true
				return dialErr()
			}
			return dialErr()
		},
		func(context.Context, string, int) error { return nil },
	)
	p := ProbeTransportsExternal(context.Background(),
		"dns.node.example", 8853, 0)
	if controlCalled {
		t.Fatal("control dialled dns.google on a custom port")
	}
	if p.DoTOK || !p.DoTInconclusive || !p.DoTNetworkFailure {
		t.Fatalf("custom DoT verdict wrong: %+v", p)
	}
	if !strings.Contains(p.Error, "not externally verifiable") ||
		strings.Contains(p.Error, "appears blocked") {
		t.Fatalf("custom DoT diagnosis wrong: %q", p.Error)
	}
}

func TestRound34ExternalDoH443GetsSplitHorizonFallback(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	nodeFallback := false
	setProbeLegs(
		func(context.Context, string, int) error { return nil },
		func(ctx context.Context, host string, _ int) error {
			if host != "cloudflare-dns.com" {
				_, nodeFallback = probeFallbackFrom(ctx)
			}
			return nil
		},
	)
	p := ProbeTransportsExternalWithFallback(context.Background(),
		"dns.node.example", 0, 443, "206.1.98.26")
	if !p.DoHOK || !nodeFallback {
		t.Fatalf("DoH :443 fallback missing: %+v fallback=%v", p, nodeFallback)
	}
}

func TestRound34InternalProbeResolverFailureLocalLeg(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	oldLocalDoT, oldLocalDoH := getProbeLocalLeg(false), getProbeLocalLeg(true)
	t.Cleanup(func() {
		setProbeLegs(oldDoT, oldDoH)
		setProbeLocalLegs(oldLocalDoT, oldLocalDoH)
	})
	// This host's resolver answers split-horizon (bind is
	// 0.0.0.0, so no public fallback exists to dial); the
	// local listeners are healthy.
	setProbeLegs(
		func(context.Context, string, int) error {
			return stageErr(probeStageNonPublic,
				errors.New("refusing non-public probe address 10.10.34.35"))
		},
		func(context.Context, string, int) error {
			return stageErr(probeStageResolve,
				errors.New("resolver failed"))
		},
	)
	localOK := func(context.Context, string, net.IP, int, *x509.CertPool) error {
		return nil
	}
	setProbeLocalLegs(localOK, localOK)
	s := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "dns.node.example", dohPort: 8443, dotPort: 853,
		bindHost: "0.0.0.0"}
	p := s.ProbeTransports(context.Background())
	if !p.DoTOK || !p.DoHOK {
		t.Fatalf("healthy local listener behind tainted resolver not ok: %+v", p)
	}
	if !strings.Contains(p.Error, "split DNS") ||
		!strings.Contains(p.Error, "panel external probe") {
		t.Fatalf("note not explicit: %q", p.Error)
	}

	// Local listener dead too: split-horizon stays definite,
	// resolver failure stays network-class.
	setProbeLocalLegs(
		func(context.Context, string, net.IP, int, *x509.CertPool) error {
			return dialErr()
		},
		func(context.Context, string, net.IP, int, *x509.CertPool) error {
			return dialErr()
		},
	)
	s2 := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "dns.node.example", dohPort: 8443, dotPort: 853,
		bindHost: "0.0.0.0"}
	p = s2.ProbeTransports(context.Background())
	if p.DoTOK || p.DoHOK {
		t.Fatalf("dead local listener read ok: %+v", p)
	}
	if p.DoTNetworkFailure {
		t.Fatalf("split-horizon + dead listener held by hysteresis: %+v", p)
	}
	if !p.DoHNetworkFailure {
		t.Fatalf("resolver failure + dead listener not network: %+v", p)
	}
}
