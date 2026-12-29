package dns

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
)

// Round 34 external-probe policy, host-panel parity, as
// amended round 36: a node-leg transport failure with a fully
// healthy same-port control is a definite network-class
// not-ready (it used to read inconclusive and mint ready DoH
// over a refused 8443), a private split-horizon answer with no
// verified fallback is inconclusive and never dialled,
// definite answers stay definite, and note/dialed state is
// per leg.

const (
	r34Host       = "dns.my-dns.cc.cd"
	r34NodeIP     = "206.1.98.26"
	r34InternalIP = "10.10.34.35"
)

// r34StubLegs installs legs that run the real resolve/vetting
// (so note/dialed state is exercised) and then return nodeErr
// for the node host and controlErr for control hosts.
func r34StubLegs(t *testing.T, nodeErr, controlErr error) *[]probeCall {
	t.Helper()
	calls := &[]probeCall{}
	fake := func(ctx context.Context, host string, port int) error {
		*calls = append(*calls, probeCall{host, port})
		if host == "dns.google" || host == "cloudflare-dns.com" {
			return controlErr
		}
		if _, err := publicProbeIPs(ctx, host); err != nil {
			return err
		}
		return nodeErr
	}
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	setProbeLegs(fake, fake)
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	// Round 42: public-record verification must not hit the
	// live network in these tests; both providers failing
	// keeps a fallback success inconclusive, as before.
	stubPublicRecordFail(t)
	return calls
}

func r34Lookup(t *testing.T, fn func(host string) []net.IP) {
	t.Helper()
	old := getProbeLookupIP()
	setProbeLookupIP(func(_ context.Context, host string) ([]net.IP, error) {
		return fn(host), nil
	})
	t.Cleanup(func() { setProbeLookupIP(old) })
}

func r34SplitLookup(t *testing.T) {
	t.Helper()
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34InternalIP)}
	})
}

func r34Legs(p TransportProbe) []string {
	if p.Error == "" {
		return nil
	}
	return strings.Split(p.Error, "; ")
}

func TestRound34PanelToNodePathDefiniteNotReady(t *testing.T) {
	for _, nodeErr := range []error{
		stageErr(probeStageDial, fmt.Errorf("dial tcp %s:853: connect: connection refused", r34NodeIP)),
		stageErr(probeStageDial, fmt.Errorf("dial tcp %s:853: i/o timeout", r34NodeIP)),
		stageErr(probeStageTLS, fmt.Errorf("read: %w", syscall.ECONNRESET)),
		stageErr(probeStageDNS, io.ErrUnexpectedEOF),
	} {
		r34SplitLookup(t)
		calls := r34StubLegs(t, nodeErr, nil)
		p := ProbeTransportsExternalWithFallback(context.Background(),
			r34Host, 853, 8443, r34NodeIP)
		// Round 48: DoH 8443 (no control) is inconclusive
		// for silent failures, definite for a refused dial.
		wantDoHInconclusive := !isConnectionRefusedProbeError(nodeErr)
		if p.DoTOK || p.DoHOK || p.DoTInconclusive ||
			p.DoHInconclusive != wantDoHInconclusive ||
			!p.DoTNetworkFailure || !p.DoHNetworkFailure {
			t.Fatalf("nodeErr %v: verdict wrong: %+v", nodeErr, p)
		}
		// Same-port controls really ran; the private split
		// address was never dialled (only the verified IP).
		var controlPorts []int
		for _, c := range *calls {
			if c.host == "dns.google" || c.host == "cloudflare-dns.com" {
				controlPorts = append(controlPorts, c.port)
			}
		}
		if len(controlPorts) != 1 {
			t.Fatalf("nodeErr %v: controls = %v", nodeErr, *calls)
		}
		legs := r34Legs(p)
		if len(legs) != 2 {
			t.Fatalf("nodeErr %v: legs = %q", nodeErr, p.Error)
		}
		for _, leg := range legs[:1] {
			for _, want := range []string{
				"via " + r34NodeIP, "split-horizon", r34InternalIP,
				"panel-to-node", "provider firewall",
				"not ready for customers", "Next steps:",
				"outside this host", "succeeded",
			} {
				if !strings.Contains(leg, want) {
					t.Fatalf("nodeErr %v: leg %q missing %q", nodeErr, leg, want)
				}
			}
		}
	}
}

func TestRound34PanelToNodeWithoutSplitAndDoH443(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	r34StubLegs(t, dialErr(), nil)
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if p.DoTInconclusive || !p.DoHInconclusive ||
		!p.DoTNetworkFailure || !p.DoHNetworkFailure {
		t.Fatalf("path failure verdict wrong: %+v", p)
	}
	if strings.Contains(p.Error, "split-horizon") {
		t.Fatalf("split note invented without split answer: %q", p.Error)
	}

	// DoH on 443: fallback dialled, same-port control, path
	// verdict definite not-ready (round 36).
	r34SplitLookup(t)
	calls := r34StubLegs(t, dialErr(), nil)
	p = ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 0, 443, r34NodeIP)
	if p.DoHInconclusive || !p.DoHNetworkFailure ||
		!strings.Contains(p.Error, "via "+r34NodeIP) ||
		!strings.Contains(p.Error, "panel-to-node") {
		t.Fatalf("DoH 443 path verdict wrong: %+v", p)
	}
	foundControl443 := false
	for _, c := range *calls {
		if c.host == "cloudflare-dns.com" && c.port == 443 {
			foundControl443 = true
		}
	}
	if !foundControl443 {
		t.Fatalf("no same-port 443 control: %v", *calls)
	}
}

func TestRound34DefiniteAnswersStayDefinite(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	certErr := stageErr(probeStageTLS,
		x509.UnknownAuthorityError{})
	// TLS/cert, invalid HTTP, invalid DNS answer: definite,
	// no control leg needed, no inconclusive, no network flag.
	for _, nodeErr := range []error{
		certErr,
		stageErr(probeStageHTTP, errors.New("DoH HTTP 502")),
		stageErr(probeStageDNS, errors.New("invalid DNS answer")),
	} {
		calls := r34StubLegs(t, nodeErr, nil)
		p := ProbeTransportsExternalWithFallback(context.Background(),
			r34Host, 853, 8443, r34NodeIP)
		if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
			p.DoTNetworkFailure || p.DoHNetworkFailure {
			t.Fatalf("definite %v misclassified: %+v", nodeErr, p)
		}
		if len(*calls) != 2 {
			t.Fatalf("definite %v ran a control leg: %v", nodeErr, *calls)
		}
	}
	// Pure leg deadline (round 46, was definite): every
	// candidate hung and nothing answered, so inconclusive
	// + public-record rescue; the record stub fails, so it
	// stays plain inconclusive, network-class, no control.
	calls := r34StubLegs(t,
		stageErr(probeStageDial, context.DeadlineExceeded), nil)
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if !p.DoTInconclusive || !p.DoHInconclusive || p.DoTOK || p.DoHOK ||
		!p.DoTNetworkFailure || !p.DoHNetworkFailure {
		t.Fatalf("deadline misclassified: %+v", p)
	}
	if len(*calls) != 2 {
		t.Fatalf("deadline ran a control leg: %v", *calls)
	}
	// gaierror with no fallback: definite, network-class.
	r34StubLegs(t, stageErr(probeStageResolve,
		errors.New("no such host")), nil)
	p = ProbeTransportsExternal(context.Background(), r34Host, 853, 0)
	if p.DoTInconclusive || !p.DoTNetworkFailure {
		t.Fatalf("gaierror misclassified: %+v", p)
	}
	// Control answering with a definite error keeps the node
	// transport failure definite.
	r34StubLegs(t, dialErr(), certErr)
	p = ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if p.DoTInconclusive || !p.DoHInconclusive ||
		!p.DoTNetworkFailure || !p.DoHNetworkFailure {
		t.Fatalf("control definite error misclassified: %+v", p)
	}
	if !strings.Contains(p.Error, "definite error") {
		t.Fatalf("control result missing from error: %q", p.Error)
	}
	// Control hitting only our deadline (round 46, was
	// definite): the control candidate hung, panel egress
	// is unproven, so inconclusive + rescue (record stub
	// fails here, plain inconclusive, never ok).
	r34StubLegs(t, dialErr(),
		stageErr(probeStageDial, context.DeadlineExceeded))
	p = ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 0, r34NodeIP)
	if !p.DoTInconclusive || p.DoTOK {
		t.Fatalf("control deadline not inconclusive: %+v", p)
	}
}

func TestRound34ControlFailureAndEgressInconclusive(t *testing.T) {
	r34Lookup(t, func(string) []net.IP {
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	// Control transport/resolve failure: panel cannot verify.
	for _, controlErr := range []error{
		dialErr(),
		stageErr(probeStageResolve, errors.New("no such host")),
		stageErr(probeStageSplitHorizon,
			errors.New("refusing non-public probe address 10.0.0.1")),
	} {
		r34StubLegs(t, dialErr(), controlErr)
		p := ProbeTransportsExternalWithFallback(context.Background(),
			r34Host, 853, 0, r34NodeIP)
		if !p.DoTInconclusive || !p.DoTNetworkFailure {
			t.Fatalf("control %v not inconclusive: %+v", controlErr, p)
		}
	}
	// Local egress block: inconclusive, no control needed.
	calls := r34StubLegs(t,
		stageErr(probeStageDial, fmt.Errorf("dial: %w", syscall.EPERM)), nil)
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 0, r34NodeIP)
	if !p.DoTInconclusive || !strings.Contains(p.Error, "local egress block") {
		t.Fatalf("egress block misclassified: %+v", p)
	}
	if len(*calls) != 1 {
		t.Fatalf("egress block ran a control leg: %v", *calls)
	}
}

func TestRound34SplitHorizonNoFallbackInconclusiveNoDial(t *testing.T) {
	// Real legs: resolve answers private, nothing is dialled.
	for _, ip := range []string{
		"10.10.34.35", "172.16.0.5", "192.168.1.5", "127.0.0.1",
		"169.254.1.1", "::1", "fe80::1", "fd00::1",
	} {
		r34Lookup(t, func(string) []net.IP {
			return []net.IP{net.ParseIP(ip)}
		})
		p := ProbeTransportsExternal(context.Background(), r34Host, 853, 8443)
		if p.DoTOK || p.DoHOK || !p.DoTInconclusive || !p.DoHInconclusive ||
			!p.DoTNetworkFailure || !p.DoHNetworkFailure {
			t.Fatalf("split %s verdict wrong: %+v", ip, p)
		}
		for _, leg := range r34Legs(p) {
			for _, want := range []string{
				ip, "split-horizon", "NOT proven", "Next step:",
				"قابل راستی‌آزمایی نیست",
			} {
				if !strings.Contains(leg, want) {
					t.Fatalf("split %s leg %q missing %q", ip, leg, want)
				}
			}
			if strings.Contains(leg, "via ") {
				t.Fatalf("split %s leg dialled something: %q", ip, leg)
			}
		}
	}
	// Reserved/documentation/transition/CGNAT: definite.
	for _, ip := range []string{
		"203.0.113.5", "192.0.2.1", "198.51.100.1", "240.0.0.1",
		"100.64.1.1", "198.18.0.1", "2001:db8::1", "64:ff9b::a9fe:a9fe",
		"2001::1", "2002:0a00:0001::1", "fec0::1",
	} {
		r34Lookup(t, func(string) []net.IP {
			return []net.IP{net.ParseIP(ip)}
		})
		p := ProbeTransportsExternal(context.Background(), r34Host, 853, 8443)
		if p.DoTOK || p.DoHOK || p.DoTInconclusive || p.DoHInconclusive ||
			p.DoTNetworkFailure || p.DoHNetworkFailure {
			t.Fatalf("reserved %s verdict wrong: %+v", ip, p)
		}
	}
}

func TestRound34PerLegNoteDoesNotLeak(t *testing.T) {
	// Round 43: inconclusive legs now ask the public-record
	// providers; stub them failing so this test never hits
	// the live network and the verdict stays plain
	// inconclusive, as before.
	stubPublicRecordFail(t)
	// DoT leg: split answer. DoH leg: public answer, healthy.
	nodeCalls := 0
	r34Lookup(t, func(host string) []net.IP {
		if host != r34Host {
			return []net.IP{net.ParseIP("8.8.4.4")}
		}
		nodeCalls++
		if nodeCalls == 1 {
			return []net.IP{net.ParseIP(r34InternalIP)}
		}
		return []net.IP{net.ParseIP(r34NodeIP)}
	})
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	setProbeLegs(
		func(ctx context.Context, host string, _ int) error {
			if host == "dns.google" {
				return nil
			}
			if _, err := publicProbeIPs(ctx, host); err != nil {
				return err
			}
			return dialErr()
		},
		func(ctx context.Context, host string, _ int) error {
			if _, err := publicProbeIPs(ctx, host); err != nil {
				return err
			}
			return nil
		},
	)
	p := ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if !p.DoHOK || p.DoTInconclusive || !p.DoTNetworkFailure {
		t.Fatalf("verdict wrong: %+v", p)
	}
	legs := r34Legs(p)
	if len(legs) != 1 || !strings.HasPrefix(legs[0], "external DoT") ||
		!strings.Contains(legs[0], "split-horizon") {
		t.Fatalf("healthy DoH leg polluted by DoT note: %q", p.Error)
	}

	// Vice versa: DoT healthy public, DoH split + path failure.
	nodeCalls = 0
	r34Lookup(t, func(host string) []net.IP {
		if host != r34Host {
			return []net.IP{net.ParseIP("1.1.1.1")}
		}
		nodeCalls++
		if nodeCalls == 1 {
			return []net.IP{net.ParseIP(r34NodeIP)}
		}
		return []net.IP{net.ParseIP(r34InternalIP)}
	})
	setProbeLegs(
		func(ctx context.Context, host string, _ int) error {
			if _, err := publicProbeIPs(ctx, host); err != nil {
				return err
			}
			return nil
		},
		func(ctx context.Context, host string, _ int) error {
			if host == "cloudflare-dns.com" {
				return nil
			}
			if _, err := publicProbeIPs(ctx, host); err != nil {
				return err
			}
			return dialErr()
		},
	)
	p = ProbeTransportsExternalWithFallback(context.Background(),
		r34Host, 853, 8443, r34NodeIP)
	if !p.DoTOK || p.DoHOK || !p.DoHInconclusive || !p.DoHNetworkFailure {
		t.Fatalf("verdict wrong: %+v", p)
	}
	legs = r34Legs(p)
	if len(legs) != 1 || !strings.HasPrefix(legs[0], "external DoH") ||
		!strings.Contains(legs[0], "split-horizon") {
		t.Fatalf("healthy DoT leg polluted by DoH note: %q", p.Error)
	}
}

func TestRound34AggregateRank(t *testing.T) {
	deadline := stageErr(probeStageDial, context.DeadlineExceeded)
	dial := dialErr()
	cert := stageErr(probeStageTLS, x509.UnknownAuthorityError{})
	egress := stageErr(probeStageDial, fmt.Errorf("dial: %w", syscall.EACCES))
	if got := aggregateProbeErr(deadline, dial); got != dial {
		t.Fatalf("deadline outranked dial: %v", got)
	}
	if got := aggregateProbeErr(dial, cert); got != cert {
		t.Fatalf("dial outranked definite: %v", got)
	}
	if got := aggregateProbeErr(egress, cert); got != cert {
		t.Fatalf("egress outranked definite: %v", got)
	}
	if got := aggregateProbeErr(dial, egress); got != egress {
		t.Fatalf("dial outranked egress block: %v", got)
	}
	// Transport classification of wrapped causes.
	if !isTransportProbeError(stageErr(probeStageTLS,
		fmt.Errorf("read: %w", syscall.ECONNRESET))) {
		t.Fatal("TLS-stage reset not transport")
	}
	if isTransportProbeError(cert) {
		t.Fatal("cert error read as transport")
	}
	if isTransportProbeError(deadline) {
		t.Fatal("internal deadline read as transport")
	}
}
