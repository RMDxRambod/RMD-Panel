package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// Round 28 regression tests: inconclusive is dial/connect-only,
// each internal leg has its own budget, a hostname change drops
// the old verdict, the external probe touches only the active
// transport, a custom DoT port gets a same-port control, and a
// custom DoH port verdict is explicitly inconclusive.

type probeCall struct {
	host string
	port int
}

// stubProbeLegs swaps the probe legs for deterministic fakes.
// nodeErr/controlErr are returned for the node host and for any
// control host (dns.google / cloudflare-dns.com) respectively.
func stubProbeLegs(t *testing.T, nodeErr, controlErr error) *[]probeCall {
	t.Helper()
	calls := &[]probeCall{}
	fake := func(ctx context.Context, host string, port int) error {
		*calls = append(*calls, probeCall{host, port})
		if host == "dns.node.example" {
			return nodeErr
		}
		return controlErr
	}
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	setProbeLegs(fake, fake)
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	return calls
}

func dialErr() error { return stageErr(probeStageDial, errors.New("connect: connection refused")) }

func TestRound28ExternalInconclusiveOnlyDial(t *testing.T) {
	conclusive := map[string]error{
		"tls":     stageErr(probeStageTLS, errors.New("tls: bad certificate")),
		"http":    stageErr(probeStageHTTP, errors.New("DoH HTTP 502")),
		"dns":     stageErr(probeStageDNS, errors.New("DNS answer does not match")),
		"resolve": stageErr(probeStageResolve, errors.New("no such host")),
	}
	for name, nodeErr := range conclusive {
		t.Run("dot_"+name, func(t *testing.T) {
			calls := stubProbeLegs(t, nodeErr, dialErr())
			p := ProbeTransportsExternal(context.Background(), "dns.node.example", 853, 0)
			if p.DoTInconclusive || p.DoTOK {
				t.Fatalf("conclusive %s failure read inconclusive/ok: %+v", name, p)
			}
			if len(*calls) != 1 {
				t.Fatalf("control probed for conclusive failure: %v", *calls)
			}
		})
		t.Run("doh_"+name, func(t *testing.T) {
			calls := stubProbeLegs(t, nodeErr, dialErr())
			p := ProbeTransportsExternal(context.Background(), "dns.node.example", 0, 8443)
			if p.DoHInconclusive || p.DoHOK {
				t.Fatalf("conclusive %s failure read inconclusive/ok: %+v", name, p)
			}
			if len(*calls) != 1 {
				t.Fatalf("control probed for conclusive failure: %v", *calls)
			}
		})
	}

	t.Run("dot_dial_dial_inconclusive", func(t *testing.T) {
		stubProbeLegs(t, dialErr(), dialErr())
		p := ProbeTransportsExternal(context.Background(), "dns.node.example", 853, 0)
		if !p.DoTInconclusive {
			t.Fatalf("dial+dial not inconclusive: %+v", p)
		}
	})
	t.Run("doh_dial_dial_inconclusive", func(t *testing.T) {
		stubProbeLegs(t, dialErr(), dialErr())
		p := ProbeTransportsExternal(context.Background(), "dns.node.example", 0, 8443)
		if !p.DoHInconclusive {
			t.Fatalf("dial+dial not inconclusive: %+v", p)
		}
	})
	// Control connected but failed TLS: egress works, so the
	// node's connect failure is conclusive.
	t.Run("dot_dial_control_tls_conclusive", func(t *testing.T) {
		stubProbeLegs(t, dialErr(), conclusive["tls"])
		p := ProbeTransportsExternal(context.Background(), "dns.node.example", 853, 0)
		if p.DoTInconclusive {
			t.Fatalf("control TLS failure read inconclusive: %+v", p)
		}
	})
	// Round 36: node transport failure with a fully healthy
	// same-port control is a definite network-class
	// not-ready. The round-34 inconclusive reading minted
	// ready DoH over a customer-refused 8443 (live 1.0.90).
	t.Run("doh_dial_control_ok_panel_to_node_definite", func(t *testing.T) {
		stubProbeLegs(t, dialErr(), nil)
		p := ProbeTransportsExternal(context.Background(), "dns.node.example", 0, 8443)
		if p.DoHInconclusive || p.DoHOK || !p.DoHNetworkFailure {
			t.Fatalf("healthy control + node dial failure not definite network not-ready: %+v", p)
		}
		if !strings.Contains(p.Error, "panel-to-node") ||
			!strings.Contains(p.Error, "provider firewall") ||
			!strings.Contains(p.Error, "not ready for customers") ||
			!strings.Contains(p.Error, "Next steps:") {
			t.Fatalf("panel-to-node diagnosis missing: %q", p.Error)
		}
	})
}

func TestRound28ExternalCustomPorts(t *testing.T) {
	t.Run("dot_custom_explicit_inconclusive", func(t *testing.T) {
		// Round 34: no same-port control exists for a custom
		// DoT port (dns.google listens only on 853); dialling
		// it proved nothing and falsely blamed panel egress.
		// Explicit inconclusive, no control call -- the DoH
		// rule below, host-panel parity.
		calls := stubProbeLegs(t, dialErr(), dialErr())
		p := ProbeTransportsExternal(context.Background(), "dns.node.example", 8853, 0)
		if !p.DoTInconclusive {
			t.Fatalf("custom DoT dial failure not inconclusive: %+v", p)
		}
		if !strings.Contains(p.Error, "not externally verifiable") {
			t.Fatalf("custom DoT verdict not explicit: %q", p.Error)
		}
		if len(*calls) != 1 {
			t.Fatalf("control probed for custom DoT port: %v", *calls)
		}
	})
	t.Run("doh_custom_explicit_inconclusive", func(t *testing.T) {
		calls := stubProbeLegs(t, dialErr(), dialErr())
		p := ProbeTransportsExternal(context.Background(), "dns.node.example", 0, 9443)
		if !p.DoHInconclusive {
			t.Fatalf("custom DoH dial failure not inconclusive: %+v", p)
		}
		if !strings.Contains(p.Error, "inconclusive") || !strings.Contains(p.Error, "not externally verifiable") {
			t.Fatalf("custom DoH verdict not explicit: %q", p.Error)
		}
		if len(*calls) != 1 {
			t.Fatalf("control probed for custom DoH port: %v", *calls)
		}
	})
	t.Run("doh_custom_http_conclusive", func(t *testing.T) {
		stubProbeLegs(t, stageErr(probeStageHTTP, errors.New("DoH HTTP 500")), dialErr())
		p := ProbeTransportsExternal(context.Background(), "dns.node.example", 0, 9443)
		if p.DoHInconclusive {
			t.Fatalf("custom DoH HTTP failure read inconclusive: %+v", p)
		}
	})
}

func TestRound28ExternalOnlyActiveTransport(t *testing.T) {
	calls := stubProbeLegs(t, nil, nil)
	p := ProbeTransportsExternal(context.Background(), "dns.node.example", 0, 8443)
	if !p.DoHOK || p.DoTOK {
		t.Fatalf("disabled DoT probed/ok: %+v", p)
	}
	if len(*calls) != 1 || (*calls)[0].port != 8443 {
		t.Fatalf("calls = %v, want only DoH 8443", *calls)
	}
	calls = stubProbeLegs(t, nil, nil)
	p = ProbeTransportsExternal(context.Background(), "dns.node.example", 853, 0)
	if !p.DoTOK || p.DoHOK {
		t.Fatalf("disabled DoH probed/ok: %+v", p)
	}
	if len(*calls) != 1 || (*calls)[0].port != 853 {
		t.Fatalf("calls = %v, want only DoT 853", *calls)
	}
}

func TestRound28InternalProbeSeparateLegBudgets(t *testing.T) {
	oldTimeout := transportProbeLegTimeout.get()
	transportProbeLegTimeout.set(120 * time.Millisecond)
	t.Cleanup(func() { transportProbeLegTimeout.set(oldTimeout) })
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })

	// DoT blackholes for its whole leg budget; DoH must still
	// get a fresh, full budget of its own.
	dotFn := func(ctx context.Context, host string, port int) error {
		<-ctx.Done()
		return stageErr(probeStageDial, ctx.Err())
	}
	var dohRemaining time.Duration
	dohFn := func(ctx context.Context, host string, port int) error {
		deadline, ok := ctx.Deadline()
		if !ok {
			return errors.New("DoH leg has no deadline")
		}
		dohRemaining = time.Until(deadline)
		return nil
	}
	setProbeLegs(dotFn, dohFn)
	s := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "dns.node.example", dohPort: 8443, dotPort: 853}
	p := s.ProbeTransports(context.Background())
	if p.DoTOK {
		t.Fatalf("blackholed DoT read ok: %+v", p)
	}
	if !p.DoHOK {
		t.Fatalf("DoH starved by DoT leg: %+v", p)
	}
	if dohRemaining < 60*time.Millisecond {
		t.Fatalf("DoH leg budget not separate: %v remaining at call", dohRemaining)
	}
}

func TestRound28SetTransportHostnameInvalidatesVerdict(t *testing.T) {
	s := &Server{certHostname: "dns.old.example"}
	s.probe = TransportProbe{DoHOK: true, DoTOK: true, CheckedAt: time.Now().Unix()}
	// Same name, different case: verdict stands.
	s.SetTransportHostname("DNS.OLD.example")
	if got := s.TransportProbeState(); !got.DoHOK || !got.DoTOK {
		t.Fatalf("same hostname invalidated verdict: %+v", got)
	}
	gen := s.probeGen.Load()
	s.SetTransportHostname("dns.new.example")
	if got := s.TransportProbeState(); got.DoHOK || got.DoTOK || got.CheckedAt != 0 {
		t.Fatalf("old verdict survived hostname change: %+v", got)
	}
	if s.probeFreshOK(true) || s.probeFreshOK(false) {
		t.Fatal("new hostname read fresh-ok on old verdict")
	}
	if s.probeGen.Load() == gen {
		t.Fatal("generation not bumped; in-flight old probe could publish")
	}
}

// Real socket classification: a refused connect is dial-stage,
// a peer that accepts TCP but cannot speak TLS is TLS-stage
// (conclusive), for both DoT and DoH legs.
func TestRound28ProbeStageRealSockets(t *testing.T) {
	req, raw, err := probeQuery()
	if err != nil {
		t.Fatal(err)
	}
	// Closed port: dial failure.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	ctx := context.Background()
	if err := probeDoTAddr(ctx, "localhost", net.ParseIP("127.0.0.1"), closedPort, req, raw, nil); !isDialProbeError(err) {
		t.Fatalf("DoT refused connect not dial-stage: %v", err)
	}
	if err := probeDoHAddr(ctx, "localhost", net.ParseIP("127.0.0.1"), closedPort, req, raw, nil); !isDialProbeError(err) {
		t.Fatalf("DoH refused connect not dial-stage: %v", err)
	}

	// Plaintext peer: TCP connects, TLS handshake fails.
	ln, err = net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	if err := probeDoTAddr(ctx, "localhost", net.ParseIP("127.0.0.1"), port, req, raw, nil); err == nil || isDialProbeError(err) {
		t.Fatalf("DoT plaintext peer not conclusive TLS failure: %v", err)
	}
	if err := probeDoHAddr(ctx, "localhost", net.ParseIP("127.0.0.1"), port, req, raw, nil); err == nil || isDialProbeError(err) {
		t.Fatalf("DoH plaintext peer not conclusive TLS failure: %v", err)
	}
}

func TestRound28AggregateProbeErr(t *testing.T) {
	dial := dialErr()
	tlsErr := stageErr(probeStageTLS, errors.New("tls"))
	if got := aggregateProbeErr(dial, tlsErr); got != tlsErr {
		t.Fatalf("conclusive did not outrank dial: %v", got)
	}
	if got := aggregateProbeErr(dial, nil); !isDialProbeError(got) {
		t.Fatalf("all-dial aggregate not dial: %v", got)
	}
	if !isDialProbeError(fmt.Errorf("wrap: %w", dial)) {
		t.Fatal("wrapped dial error not recognized")
	}
}
