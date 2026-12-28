package dns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// Round 31: internal probe behind NAT without hairpin, the
// periodic listener self-heal, and negative-port transports
// staying unbound.

func TestRound31InternalProbeLocalFallbackOK(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	oldLocalDoT, oldLocalDoH := getProbeLocalLeg(false), getProbeLocalLeg(true)
	t.Cleanup(func() {
		setProbeLegs(oldDoT, oldDoH)
		setProbeLocalLegs(oldLocalDoT, oldLocalDoH)
	})
	// Public dial refused (no hairpin); local listener healthy.
	setProbeLegs(
		func(context.Context, string, int) error { return dialErr() },
		func(context.Context, string, int) error { return dialErr() },
	)
	var localHosts []string
	localOK := func(_ context.Context, host string, ip net.IP, port int, _ *x509.CertPool) error {
		localHosts = append(localHosts, host+"@"+ip.String())
		return nil
	}
	setProbeLocalLegs(localOK, localOK)
	s := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "dns.node.example", dohPort: 8443, dotPort: 853,
		bindHost: "192.168.1.10"}
	p := s.ProbeTransports(context.Background())
	if !p.DoTOK || !p.DoHOK {
		t.Fatalf("local-healthy NAT node not ok: %+v", p)
	}
	if p.DoTNetworkFailure || p.DoHNetworkFailure {
		t.Fatalf("local ok still marked network failure: %+v", p)
	}
	if !strings.Contains(p.Error, "local listener") ||
		!strings.Contains(p.Error, "panel external probe") ||
		!strings.Contains(p.Error, "192.168.1.10") {
		t.Fatalf("note not explicit: %q", p.Error)
	}
	if len(localHosts) == 0 || !strings.HasPrefix(localHosts[0], "dns.node.example@192.168.1.10") {
		t.Fatalf("local leg SNI/bind wrong: %v", localHosts)
	}

	// Local listener also dead: verdict stays network failure.
	setProbeLocalLegs(
		func(context.Context, string, net.IP, int, *x509.CertPool) error {
			return dialErr()
		},
		func(context.Context, string, net.IP, int, *x509.CertPool) error {
			return dialErr()
		},
	)
	p = s.ProbeTransports(context.Background())
	// Hysteresis holds the previous ok through failure 1, but
	// the fresh run itself must record the network failure.
	if !p.DoTNetworkFailure || !p.DoHNetworkFailure {
		t.Fatalf("dead local listener not network failure: %+v", p)
	}
	if !strings.Contains(p.Error, "local listener check also failed") {
		t.Fatalf("error does not name local failure: %q", p.Error)
	}
}

// Round 35 supersedes the round-31 contract: a TLS/DNS hard
// failure on the PUBLIC path now consults the local leg too
// (a provider interceptor or wrong service on the public
// address is not this listener). Rescue requires the local
// listener itself to answer with the same SNI and certificate
// verification; the definite verdict when it cannot is pinned
// in round35_dot_test.go.
func TestRound31InternalProbeHardFailureLocalLeg(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	oldLocalDoT, oldLocalDoH := getProbeLocalLeg(false), getProbeLocalLeg(true)
	t.Cleanup(func() {
		setProbeLegs(oldDoT, oldDoH)
		setProbeLocalLegs(oldLocalDoT, oldLocalDoH)
	})
	setProbeLegs(
		func(context.Context, string, int) error {
			return stageErr(probeStageTLS, errors.New("tls: bad certificate"))
		},
		func(context.Context, string, int) error {
			// Round 34: a resolver failure now consults the
			// local leg (split-horizon on this host); the
			// hard-failure class here is TLS/DNS.
			return stageErr(probeStageDNS, errors.New("invalid DNS answer"))
		},
	)
	localCalled := false
	localOK := func(context.Context, string, net.IP, int, *x509.CertPool) error {
		localCalled = true
		return nil
	}
	setProbeLocalLegs(localOK, localOK)
	s := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "dns.node.example", dohPort: 8443, dotPort: 853}
	p := s.ProbeTransports(context.Background())
	if !p.DoTOK || !p.DoHOK || !localCalled {
		t.Fatalf("healthy local listener behind public hard failure not rescued: %+v localCalled=%v", p, localCalled)
	}
	if !strings.Contains(p.Error, "public check failed") {
		t.Fatalf("note does not name the public failure: %q", p.Error)
	}
}

// Real sockets: public leg stubbed refused, the actual local
// DoT/DoH listeners answer with SNI=hostname and a real DNS
// answer, certificate verified against the test CA.
func TestRound31InternalProbeLocalRealSockets(t *testing.T) {
	tlsCfg := selfSignedTLS(t) // CA-signed for "localhost"
	cert := tlsCfg.Certificates[0]
	pool := x509.NewCertPool()
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	// The CA is not in the chain; rebuild a pool from the
	// signing CA by re-deriving: selfSignedTLS signs with a
	// throwaway CA, so instead pin the leaf itself — Go
	// accepts a leaf in RootCAs as a trust anchor.
	pool.AddCert(leaf)

	answer := func(raw []byte) []byte {
		req := new(mdns.Msg)
		if err := req.Unpack(raw); err != nil {
			return nil
		}
		resp := new(mdns.Msg)
		resp.SetReply(req)
		out, _ := resp.Pack()
		return out
	}
	dotLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"dot"}})
	if err != nil {
		t.Fatal(err)
	}
	defer dotLn.Close()
	go func() {
		for {
			conn, err := dotLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 65536)
				n, err := conn.Read(buf)
				if err != nil || n < 2 {
					return
				}
				out := answer(buf[2:n])
				if out == nil {
					return
				}
				_, _ = conn.Write(append([]byte{byte(len(out) >> 8), byte(len(out))}, out...))
			}(conn)
		}
	}()
	dohLn, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert}, NextProtos: []string{"http/1.1"}})
	if err != nil {
		t.Fatal(err)
	}
	defer dohLn.Close()
	go func() {
		_ = http.Serve(dohLn, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
			if err != nil {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(answer(raw))
		}))
	}()

	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	t.Cleanup(func() { setProbeLegs(oldDoT, oldDoH) })
	setProbeLegs(
		func(context.Context, string, int) error { return dialErr() },
		func(context.Context, string, int) error { return dialErr() },
	)
	s := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "localhost", bindHost: "127.0.0.1",
		dotPort:      dotLn.Addr().(*net.TCPAddr).Port,
		dohPort:      dohLn.Addr().(*net.TCPAddr).Port,
		probeRootCAs: pool}
	// Custom high ports are probe-allowed (>=1024, not sensitive).
	p := s.ProbeTransports(context.Background())
	if !p.DoTOK || !p.DoHOK {
		t.Fatalf("real local listeners not ok: %+v", p)
	}
	if !strings.Contains(p.Error, "local listener at 127.0.0.1:") {
		t.Fatalf("note missing local address: %q", p.Error)
	}
}

// The panel server's internal node self-heals a dead DoT/DoH
// listener on the periodic ensure tick, with no settings save
// or restart (round 31; the agent already reconciled).
func TestRound31EnsureLoopSelfHealsListener(t *testing.T) {
	oldInterval := transportEnsureInterval.get()
	transportEnsureInterval.set(50 * time.Millisecond)
	t.Cleanup(func() { transportEnsureInterval.set(oldInterval) })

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
		s.SetTransportHostname("localhost")
		if err := s.Start(); err == nil {
			break
		}
		s.Stop()
		if attempt >= 4 {
			t.Fatal("start failed")
		}
	}
	defer s.Stop()
	if !s.dotIsServing() || !s.dohIsServing() {
		t.Fatal("listeners not serving after start")
	}
	// Kill the DoT listener the way a dead serve loop leaves
	// it: socket closed, serving generation cleared.
	s.tlsMu.Lock()
	if s.dotLn != nil {
		_ = s.dotLn.Close()
		s.dotLn = nil
	}
	s.dotServer = nil
	s.dotServingGen.Store(0)
	s.tlsMu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s.dotIsServing() {
			conn, err := net.DialTimeout("tcp",
				net.JoinHostPort("127.0.0.1", strconv.Itoa(dotPort)),
				300*time.Millisecond)
			if err == nil {
				_ = conn.Close()
				return // self-healed and accepting
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("ensure loop did not revive the DoT listener")
}

// Negative-port (transports_disabled) listeners never bind,
// even when an enable directive arrives later.
func TestRound31NegativePortsNeverBind(t *testing.T) {
	dnsPort := freePort(t)
	s := NewServer(stubHandler{}, selfSignedTLS(t),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
		"127.0.0.1", dnsPort, -1, -1)
	s.SetTransportHostname("localhost")
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Stop()
	if err := s.SetDoTEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDoHEnabled(true); err != nil {
		t.Fatal(err)
	}
	if err := s.EnsureTLSListeners(); err != nil {
		t.Fatal(err)
	}
	if s.dotWanted || s.dohWanted || s.dotIsServing() || s.dohIsServing() {
		t.Fatalf("disabled transports wanted/serving: dot=%v doh=%v",
			s.dotWanted, s.dohWanted)
	}
}
