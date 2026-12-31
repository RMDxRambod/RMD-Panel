package proxy

import (
	"net"
	"testing"

	"whiteprivatedns/internal/database"
)

// Round 71: BoundPorts/BindErrors report the real bind
// outcome. An optional PlayStation port held by another
// service is degraded (recorded, excluded from BoundPorts),
// never silently missing and never fatal in strict mode.
func TestRound71BoundPortsAndBindErrors(t *testing.T) {
	hold := func() (net.Listener, int) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return ln, ln.Addr().(*net.TCPAddr).Port
	}
	freePort := func() int {
		ln, port := hold()
		_ = ln.Close()
		return port
	}

	held, heldPort := hold()
	defer held.Close()
	httpsPort, httpPort, psPort := freePort(), freePort(), freePort()

	s := NewServer(database.SNIProxySettings{
		Enabled:          true,
		HTTPSPort:        httpsPort,
		HTTPPort:         httpPort,
		PlayStationPorts: []int{psPort, heldPort, httpsPort},
	}, "127.0.0.1", "", nil)
	if err := s.StartStrict(); err != nil {
		t.Fatalf("strict start with held optional port: %v", err)
	}
	defer s.Stop()

	bound := map[int]bool{}
	for _, p := range s.BoundPorts() {
		bound[p] = true
	}
	for _, p := range []int{httpsPort, httpPort, psPort} {
		if !bound[p] {
			t.Errorf("port %d bound but missing from BoundPorts %v",
				p, s.BoundPorts())
		}
	}
	if bound[heldPort] {
		t.Errorf("held port %d reported bound: %v",
			heldPort, s.BoundPorts())
	}
	errs := s.BindErrors()
	if errs[heldPort] == "" {
		t.Errorf("held port %d missing from BindErrors %v",
			heldPort, errs)
	}
	// The duplicate httpsPort in the PlayStation list must
	// not record a phantom self-conflict.
	if _, phantom := errs[httpsPort]; phantom {
		t.Errorf("duplicate port %d recorded bind error %q",
			httpsPort, errs[httpsPort])
	}

	s.Stop()
	if got := s.BoundPorts(); len(got) != 0 {
		t.Errorf("BoundPorts after Stop = %v, want empty", got)
	}
	if s.BindErrors()[heldPort] == "" {
		t.Error("bind error must stay reportable after Stop")
	}
}
