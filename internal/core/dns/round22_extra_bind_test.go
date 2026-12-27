package dns

import (
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// Round 22: the second address of the same host serves plain
// DNS on UDP+TCP; an unbindable second address never takes
// the primary down and never reports as serving.
func TestRound22ExtraBindServing(t *testing.T) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	start := func(extra string) (*Server, int) {
		for attempt := 0; ; attempt++ {
			port := freePort(t)
			s := NewServer(stubHandler{}, cfg,
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}),
				"127.0.0.1", port, freePort(t), freePort(t))
			if extra != "" {
				s.SetExtraBindHosts(extra)
			}
			if err := s.Start(); err == nil {
				return s, port
			}
			if attempt > 20 {
				t.Fatal("could not start server")
			}
		}
	}

	s, port := start("127.0.0.2")
	defer s.Stop()
	if !s.ExtraBindServing("127.0.0.2") {
		t.Fatal("extra bind 127.0.0.2 not serving")
	}
	// TCP on the second address answers (listener accepts).
	conn, err := net.DialTimeout("tcp",
		net.JoinHostPort("127.0.0.2", strconv.Itoa(port)), 2*time.Second)
	if err != nil {
		t.Fatalf("tcp dial secondary: %v", err)
	}
	_ = conn.Close()

	// Unassigned address: primary still starts, secondary not
	// serving (so panels never advertise it).
	s2, _ := start("203.0.113.222")
	defer s2.Stop()
	if s2.ExtraBindServing("203.0.113.222") {
		t.Fatal("unassigned secondary reported serving")
	}
	if !s2.Running() {
		t.Fatal("primary down because secondary bind failed")
	}
}
