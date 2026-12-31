package main

import (
	"net"
	"slices"
	"testing"

	"whiteprivatedns/internal/core/dns"
	"whiteprivatedns/internal/core/matcher"
	"whiteprivatedns/internal/core/proxy"
	"whiteprivatedns/internal/database"
)

// Round 75: the single-tenant DNS handler learns the relay's
// REAL bound ports (like a node tenant), so 3478-3480/8080
// are relayable only when actually bound.
func TestRound75EngineSyncsBoundRelayPorts(t *testing.T) {
	freePort := func() int {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		_ = ln.Close()
		return port
	}
	httpsPort, httpPort := freePort(), freePort()
	sni := proxy.NewServer(database.SNIProxySettings{
		Enabled:   true,
		HTTPSPort: httpsPort,
		HTTPPort:  httpPort,
		// No PlayStation ports configured: 3478-3480/8080
		// must NOT read as relayable.
	}, "127.0.0.1", "", nil)
	handler := dns.NewHandler(nil, nil, matcher.NewMatcher(),
		nil, nil, "198.51.100.1")
	handler.SetRelayPorts(sni.BoundPorts())
	if got := handler.RelayPorts(); len(got) != 0 {
		t.Fatalf("before start RelayPorts = %v, want empty", got)
	}
	engine := &defaultNodeEngine{
		sni:     sni,
		dns:     dns.NewServer(handler, nil, nil, "127.0.0.1", -1, -1, -1),
		handler: handler,
	}
	if err := sni.StartStrict(); err != nil {
		t.Fatalf("relay start: %v", err)
	}
	engine.syncRelayPorts()
	got := handler.RelayPorts()
	for _, want := range []int{httpsPort, httpPort} {
		if !slices.Contains(got, want) {
			t.Errorf("RelayPorts %v missing bound %d", got, want)
		}
	}
	for _, notBound := range []int{3478, 3479, 3480, 8080} {
		if slices.Contains(got, notBound) {
			t.Errorf("RelayPorts %v claims unbound %d relayable",
				got, notBound)
		}
	}
	engine.Stop()
	if got := handler.RelayPorts(); len(got) != 0 {
		t.Fatalf("after stop RelayPorts = %v, want empty", got)
	}
}
