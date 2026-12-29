package dns

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
)

// Round 31 split-horizon: the shared-host panel resolver answers
// the node hostname with a host-internal address while the
// public A record is the node's public IP. The probe must dial
// only the gateway's verified public IP (SNI still the
// hostname), never a resolved private address, and never use
// the fallback for control legs.
func TestRound31SplitHorizonFallback(t *testing.T) {
	oldLookup := getProbeLookupIP()
	t.Cleanup(func() { setProbeLookupIP(oldLookup) })
	setProbeLookupIP(func(_ context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("10.10.34.35")}, nil
	})

	// With a verified public fallback: only it is returned.
	note := ""
	ctx := withProbeFallback(context.Background(), "206.1.98.26", &note)
	ips, err := publicProbeIPs(ctx, "dns.my-dns.cc.cd")
	if err != nil {
		t.Fatalf("fallback resolve: %v", err)
	}
	if len(ips) != 1 || ips[0].String() != "206.1.98.26" {
		t.Fatalf("fallback ips = %v, want [206.1.98.26]", ips)
	}
	if !strings.Contains(note, "split-horizon") || !strings.Contains(note, "10.10.34.35") {
		t.Fatalf("note = %q, want split-horizon substitution recorded", note)
	}

	// Without a fallback the private answer is refused
	// (split-horizon inconclusive at the verdict level).
	if _, err := publicProbeIPs(context.Background(), "dns.my-dns.cc.cd"); err == nil ||
		!strings.Contains(err.Error(), "refusing non-public") {
		t.Fatalf("no-fallback err = %v, want refusing non-public", err)
	}

	// A private/garbage fallback is absent, never dialled.
	for _, bad := range []string{"10.10.34.35", "192.168.1.5", "not-an-ip", "203.0.113.5"} {
		note := ""
		ctx := withProbeFallback(context.Background(), bad, &note)
		if _, err := publicProbeIPs(ctx, "dns.my-dns.cc.cd"); err == nil ||
			!strings.Contains(err.Error(), "refusing non-public") {
			t.Fatalf("fallback %q err = %v, want refusing non-public", bad, err)
		}
	}

	// Mixed public+private answer: none of it is dialled.
	setProbeLookupIP(func(_ context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("10.10.34.35")}, nil
	})
	note = ""
	ctx = withProbeFallback(context.Background(), "206.1.98.26", &note)
	ips, err = publicProbeIPs(ctx, "dns.my-dns.cc.cd")
	if err != nil || len(ips) != 1 || ips[0].String() != "206.1.98.26" {
		t.Fatalf("mixed answer ips = %v err = %v, want only fallback", ips, err)
	}
}

// The external probe passes the fallback to node legs only;
// control legs must not carry it.
func TestRound31ExternalFallbackNodeLegsOnly(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	var nodeFallback, controlFallback bool
	dialErr := stageErr(probeStageDial, errors.New("connect refused"))
	setProbeLegs(
		func(ctx context.Context, host string, port int) error {
			_, has := probeFallbackFrom(ctx)
			if host == "dns.google" {
				controlFallback = has
				return nil // control proves egress
			}
			nodeFallback = has
			return dialErr
		},
		func(ctx context.Context, host string, port int) error { return nil },
	)
	// Round 46: healthy-control leg enters the record
	// rescue; stub the record unverifiable so the round-36
	// definite verdict is what is asserted (no live lookup).
	stubPublicRecordFail(t)
	p := ProbeTransportsExternalWithFallback(context.Background(),
		"dns.my-dns.cc.cd", 853, 0, "206.1.98.26")
	if !nodeFallback {
		t.Fatal("node leg did not carry the verified fallback")
	}
	if controlFallback {
		t.Fatal("control leg carried the node fallback")
	}
	// Round 36 (+46 unverifiable record): node dial failure
	// + healthy control is a definite network-class
	// not-ready, not inconclusive.
	if p.DoTOK || !p.DoTNetworkFailure || p.DoTInconclusive {
		t.Fatalf("probe = %+v, want definite network not-ready", p)
	}
}
