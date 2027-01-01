package netutil

import (
	"net"
	"testing"
	"time"
)

// Round 86 (7): one source cannot hold the whole global
// pool; over-cap connections from it are closed while
// other sources (and slots freed by close) still accept.
func TestRound86LimitListenerPerSource(t *testing.T) {
	base, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	lim := LimitListenerPerSource(base, 8, 2)
	t.Cleanup(func() { _ = lim.Close() })

	accept := func() net.Conn {
		t.Helper()
		_ = base.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
		c, err := lim.Accept()
		if err != nil {
			t.Fatalf("accept: %v", err)
		}
		return c
	}

	// Two held connections from 127.0.0.1 fill its allowance.
	dialTo(t, lim)
	first := accept()
	dialTo(t, lim)
	second := accept()

	// A third from the same source is accepted-and-closed by
	// the listener; the next Accept must not hand it out.
	over, err := net.Dial("tcp", lim.Addr().String())
	if err != nil {
		t.Fatalf("dial over-cap: %v", err)
	}
	defer func() { _ = over.Close() }()
	_ = over.SetReadDeadline(time.Now().Add(2 * time.Second))
	// Drive one Accept in the background: it should consume
	// and close the over-cap conn, then wait for a real one.
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := lim.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	buf := make([]byte, 1)
	if _, err := over.Read(buf); err == nil {
		t.Fatal("over-cap connection was not closed")
	}
	select {
	case c := <-accepted:
		_ = c.Close()
		t.Fatal("over-cap connection was handed to the serve loop")
	case <-time.After(150 * time.Millisecond):
	}

	// Freeing one held slot lets the same source back in.
	_ = first.Close()
	dialTo(t, lim)
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("source not re-admitted after freeing a slot")
	}
	_ = second.Close()
}

func TestRound86SourceKey(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7:1234":          "203.0.113.7",
		"[2001:db8:1:2::5]:1234":    "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff::9]:53": "2001:db8:1:2::/64",
	}
	for in, want := range cases {
		addr := &net.TCPAddr{}
		host, port, _ := net.SplitHostPort(in)
		addr.IP = net.ParseIP(host)
		if port == "53" {
			addr.Port = 53
		} else {
			addr.Port = 1234
		}
		if got := sourceKey(addr); got != want {
			t.Errorf("sourceKey(%s) = %q, want %q", in, got, want)
		}
	}
}
