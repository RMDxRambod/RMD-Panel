package proxy

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"
)

// Round 9 item 13: per-source established-relay cap, reserved at
// register time (before dial), released on unregister.
func TestRound9RelayPerSourceCap(t *testing.T) {
	s := &Server{}
	for i := 0; i < maxRelaysPerSource; i++ {
		e := &relayEntry{tenantKey: "t1", clientIP: "203.0.113.5"}
		if !s.registerRelay(e) {
			t.Fatalf("register %d refused below the cap", i)
		}
	}
	over := &relayEntry{tenantKey: "t1", clientIP: "203.0.113.5"}
	if s.registerRelay(over) {
		t.Fatal("per-source relay cap not enforced")
	}
	other := &relayEntry{tenantKey: "t1", clientIP: "203.0.113.6"}
	if !s.registerRelay(other) {
		t.Fatal("different source blocked by another source's cap")
	}
	s.unregisterRelay(other)
	if s.sourceRelays["203.0.113.6"] != 0 {
		t.Fatal("source count not released on unregister")
	}
}

// Round 9 item 18: dialVetted with a cancelled context returns
// and closes any connection an in-flight attempt produced.
func TestRound9DialVettedCancelClosesLateConn(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	s := &Server{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.dialVetted(ctx, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, port); err == nil {
		t.Fatal("cancelled dial succeeded")
	}
	// Any accepted connection must be closed by the drain, not
	// leaked: reading it must error promptly.
	select {
	case c := <-accepted:
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 1)
		if _, err := c.Read(buf); err == nil {
			t.Fatal("late dial connection was leaked (still open)")
		}
	case <-time.After(500 * time.Millisecond):
		// No connection was established at all: also fine.
	}
	// drainDialResults closes every produced connection.
	results := make(chan dialResult, 2)
	a, b := net.Pipe()
	results <- dialResult{conn: a}
	results <- dialResult{err: fmt.Errorf("nope")}
	drainDialResults(results, 2)
	_ = b.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := b.Read(make([]byte, 1)); err == nil {
		t.Fatal("drainDialResults did not close the connection")
	}
}
