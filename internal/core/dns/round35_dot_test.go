package dns

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"
)

// Round 35: the DNS library's 2s first-read default cut a slow
// DoT handshake (lossy mobile path, filtered panel egress)
// before the first query, reading as a refused/short 853 while
// the listener was healthy. A client that waits >2s before its
// ClientHello must still complete the handshake and get an
// answer.
func TestRound35SlowDoTHandshakeSurvives(t *testing.T) {
	var s *Server
	var dotPort int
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
		dnsPort, dohPort := next(), next()
		dotPort = next()
		s = NewServer(stubHandler{}, selfSignedTLS(t),
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
			"127.0.0.1", dnsPort, dotPort, dohPort)
		s.SetTransportHostname("localhost")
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
	if s.dotServer.ReadTimeout != streamReadTimeout ||
		s.dotServer.WriteTimeout != streamWriteTimeout ||
		s.tcpServer.ReadTimeout != streamReadTimeout {
		t.Fatalf("stream timeouts dot=%v/%v tcp=%v, want %v/%v",
			s.dotServer.ReadTimeout, s.dotServer.WriteTimeout,
			s.tcpServer.ReadTimeout,
			streamReadTimeout, streamWriteTimeout)
	}
	if dot, doh := s.TransportPorts(); dot != dotPort || doh <= 0 {
		t.Fatalf("TransportPorts = %d/%d, want dot=%d", dot, doh, dotPort)
	}

	raw, err := net.DialTimeout("tcp",
		net.JoinHostPort("127.0.0.1", strconv.Itoa(dotPort)),
		5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	// Slower than the library's old 2s first-read default.
	time.Sleep(2300 * time.Millisecond)
	conn := tls.Client(raw, &tls.Config{
		ServerName: "localhost", NextProtos: []string{alpnDoT},
		InsecureSkipVerify: true, // test CA, not in system roots
	})
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := conn.Handshake(); err != nil {
		t.Fatalf("slow DoT handshake failed: %v", err)
	}
	q := new(mdns.Msg)
	q.SetQuestion("example.com.", mdns.TypeA)
	rawQ, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(rawQ)))
	if _, err := conn.Write(append(lenBuf[:], rawQ...)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		t.Fatalf("slow DoT answer length: %v", err)
	}
	answer := make([]byte, binary.BigEndian.Uint16(lenBuf[:]))
	if _, err := io.ReadFull(conn, answer); err != nil {
		t.Fatalf("slow DoT answer: %v", err)
	}
	resp := new(mdns.Msg)
	if err := resp.Unpack(answer); err != nil || resp.Id != q.Id {
		t.Fatalf("slow DoT answer invalid: %v id=%d want %d",
			err, resp.Id, q.Id)
	}
}

// Round 35: a TLS failure on the public path (provider
// interceptor / wrong service on the public address) must not
// hard-fail the internal verdict when the local listener itself
// answers with the same SNI and certificate verification; with
// the local listener dead too, it stays definite.
func TestRound35InternalProbePublicTLSFailureLocalLeg(t *testing.T) {
	oldDoT, oldDoH := getProbeDoT(), getProbeDoH()
	oldLocalDoT, oldLocalDoH := getProbeLocalLeg(false), getProbeLocalLeg(true)
	t.Cleanup(func() {
		setProbeLegs(oldDoT, oldDoH)
		setProbeLocalLegs(oldLocalDoT, oldLocalDoH)
	})
	tlsErr := func(context.Context, string, int) error {
		return stageErr(probeStageTLS,
			errors.New("tls: first record does not look like a TLS handshake"))
	}
	setProbeLegs(tlsErr, tlsErr)
	localOK := func(context.Context, string, net.IP, int, *x509.CertPool) error {
		return nil
	}
	setProbeLocalLegs(localOK, localOK)
	s := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "dns.node.example", dohPort: 8443, dotPort: 853,
		bindHost: "0.0.0.0"}
	p := s.ProbeTransports(context.Background())
	if !p.DoTOK || !p.DoHOK {
		t.Fatalf("healthy local listener behind public TLS failure not ok: %+v", p)
	}
	if !strings.Contains(p.Error, "interceptor") {
		t.Fatalf("note does not name the public path: %q", p.Error)
	}

	localDead := func(context.Context, string, net.IP, int, *x509.CertPool) error {
		return stageErr(probeStageTLS,
			errors.New("tls: certificate expired"))
	}
	setProbeLocalLegs(localDead, localDead)
	s2 := &Server{dohWanted: true, dotWanted: true, running: true,
		certHostname: "dns.node.example", dohPort: 8443, dotPort: 853,
		bindHost: "0.0.0.0"}
	p = s2.ProbeTransports(context.Background())
	if p.DoTOK || p.DoHOK || p.DoTNetworkFailure || p.DoHNetworkFailure {
		t.Fatalf("dead local listener + TLS failure not definite: %+v", p)
	}
}
