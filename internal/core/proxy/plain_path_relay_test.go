package proxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"whiteprivatedns/internal/database"
)

// Plain-path relay regressions:
//
//  1. Idle is a property of the CONNECTION, not of one
//     direction. A download is application-silent from the
//     client for minutes (only TCP ACKs flow back, which no
//     Read sees); the old per-direction deadline half-closed
//     the target socket one idle window into every long
//     download and the server aborted it as a departed
//     client.
//  2. A registered client's TLS connection to the node IP
//     with a proxied SNI relays end to end, resolving the
//     target through the injected upstream-pool lookup —
//     never /etc/resolv.conf.

func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, err := ln.Accept()
		ch <- accepted{c, err}
	}()
	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	a := <-ch
	if a.err != nil {
		t.Fatal(a.err)
	}
	return client, a.conn
}

func TestRelayOneWayDownloadSurvivesIdleWindow(t *testing.T) {
	s := NewServer(database.SNIProxySettings{}, "127.0.0.1", "", nil)
	// client <-> relay <-> target, two loopback pairs.
	clientSide, relayClient := tcpPair(t)
	relayTarget, targetSide := tcpPair(t)
	defer clientSide.Close()
	defer targetSide.Close()

	const idle = 300 * time.Millisecond
	done := make(chan struct{})
	go func() {
		s.relay(relayClient, relayTarget, idle, nil)
		close(done)
	}()

	// Target streams for ~3 idle windows; client sends
	// nothing at all (the download shape).
	go func() {
		for i := 0; i < 12; i++ {
			if _, err := targetSide.Write([]byte("chunk\n")); err != nil {
				return
			}
			time.Sleep(75 * time.Millisecond)
		}
	}()
	_ = clientSide.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 6)
	for i := 0; i < 12; i++ {
		if _, err := io.ReadFull(clientSide, buf); err != nil {
			t.Fatalf("download died at chunk %d (one-way idle half-close?): %v", i, err)
		}
	}
	// The client->target direction must still be open after
	// >1 idle window of client silence: a late upload byte
	// reaches the target instead of a FIN having closed it.
	if _, err := clientSide.Write([]byte("ping")); err != nil {
		t.Fatalf("client write after one-way download: %v", err)
	}
	_ = targetSide.SetReadDeadline(time.Now().Add(2 * time.Second))
	ping := make([]byte, 4)
	if _, err := io.ReadFull(targetSide, ping); err != nil {
		t.Fatalf("target never saw late upload (half-closed during download): %v", err)
	}
	if string(ping) != "ping" {
		t.Fatalf("target read %q, want ping", ping)
	}

	// Now both directions go silent: the relay must reap the
	// connection within ~2 idle windows, not hold it forever.
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("idle relay not reaped after both directions went silent")
	}
}

type registeredRelayAccess struct{ ip string }

func (a registeredRelayAccess) IsIPAllowed(ip string) (*database.Client, bool) {
	if ip == a.ip {
		return &database.Client{
			ID: "u1", Name: "Rico", ProfilePlan: "gaming",
			Enabled: true,
		}, true
	}
	return nil, false
}
func (a registeredRelayAccess) IsAllowAll() bool { return false }

func TestRelayRegisteredClientSNIEndToEnd(t *testing.T) {
	// Real TLS target on loopback. The guard rightly refuses
	// to resolve a name TO loopback, so the lookup returns a
	// public address and the dial seam connects to the local
	// target — admission, SNI parsing, fragmentation and the
	// byte relay under test are the production paths.
	cert := selfSignedCert(t)
	targetLn, err := tls.Listen("tcp", "127.0.0.1:0",
		&tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer targetLn.Close()
	go func() {
		conn, err := targetLn.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4)
		if _, err := io.ReadFull(conn, buf); err == nil {
			_, _ = conn.Write([]byte("pong"))
		}
	}()

	s := NewServer(database.SNIProxySettings{
		Enabled: true, HTTPSPort: 443, Timeout: 10 * time.Second,
	}, "127.0.0.1", "", registeredRelayAccess{ip: "127.0.0.1"})
	s.SetClientDomainPolicy(func(c *database.Client, host string) bool {
		return host == "auth.np.ac.playstation.net"
	})
	lookedUp := ""
	s.SetLookupIP(func(_ context.Context, host string) ([]netip.Addr, error) {
		lookedUp = host
		return []netip.Addr{netip.MustParseAddr("45.33.20.20")}, nil
	})
	s.dialFunc = func(ctx context.Context, addrs []netip.Addr, port int) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", targetLn.Addr().String())
	}

	relayLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer relayLn.Close()
	go func() {
		conn, err := relayLn.Accept()
		if err != nil {
			return
		}
		s.handleConnection(context.Background(), conn, true, 443)
	}()

	// The subscriber connects to the NODE address with the
	// proxied name as SNI, exactly as DNS steered them.
	conn, err := tls.Dial("tcp", relayLn.Addr().String(), &tls.Config{
		ServerName:         "auth.np.ac.playstation.net",
		InsecureSkipVerify: true, // test fixture cert
	})
	if err != nil {
		t.Fatalf("TLS through relay: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("relay echo: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("relay echo = %q, want pong", buf)
	}
	if lookedUp != "auth.np.ac.playstation.net" {
		t.Fatalf("target resolved via injected lookup for %q", lookedUp)
	}
}

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "auth.np.ac.playstation.net"},
		DNSNames:     []string{"auth.np.ac.playstation.net"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(
		rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		t.Fatal(err)
	}
	return cert
}
