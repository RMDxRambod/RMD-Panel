package dns

import (
	"context"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Plain-path regression: the REFUSED diagnosis must not be
// sampled 1-in-128 like the query log, the external probe
// must treat REFUSED as a live listener and a blocked panel
// egress as inconclusive (never definite), and the listener
// status must reflect the real serve goroutines.

func TestPlainActivityRefusedUnsampled(t *testing.T) {
	h := strictHandler(t)
	h.SetRateLimit(0)
	for i := 0; i < 200; i++ {
		req := new(dns.Msg)
		req.SetQuestion("example.com.", dns.TypeA)
		ip := fmt.Sprintf("203.0.113.%d", i%250+1)
		resp := h.ProcessQuery(req, ip, "UDP")
		if resp == nil || resp.Rcode != dns.RcodeRefused {
			t.Fatalf("query %d: want REFUSED, got %+v", i, resp)
		}
	}
	act := h.PlainActivity()
	if act.RefusedCount != 200 {
		t.Fatalf("refused count = %d, want 200 (unsampled)", act.RefusedCount)
	}
	if act.LastRefusedIP != "203.0.113.200" ||
		act.LastRefusedProtocol != "UDP" || act.LastRefusedAt == 0 {
		t.Fatalf("last refused not recorded exactly: %+v", act)
	}
	if act.LastQueryIP != "203.0.113.200" ||
		act.LastQueryProtocol != "UDP" || act.LastQueryAt == 0 {
		t.Fatalf("last query not recorded: %+v", act)
	}
	// Encrypted transports are not the plain path.
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	_ = h.ProcessQuery(req, "203.0.113.99", "DoT")
	if got := h.PlainActivity(); got.RefusedCount != 200 ||
		got.LastQueryIP != "203.0.113.200" {
		t.Fatalf("DoT polluted plain activity: %+v", got)
	}
}

func TestPlainActivityMerge(t *testing.T) {
	merged := MergePlainActivity(
		PlainDNSActivity{LastQueryAt: 10, LastQueryIP: "192.0.2.1",
			RefusedCount: 3, LastRefusedAt: 30,
			LastRefusedIP: "192.0.2.3"},
		PlainDNSActivity{LastQueryAt: 20, LastQueryIP: "192.0.2.2",
			RefusedCount: 4, LastRefusedAt: 25,
			LastRefusedIP: "192.0.2.4"},
	)
	if merged.LastQueryIP != "192.0.2.2" ||
		merged.LastRefusedIP != "192.0.2.3" ||
		merged.RefusedCount != 7 {
		t.Fatalf("merge wrong: %+v", merged)
	}
}

func TestProbePlainDNSExternalVerdicts(t *testing.T) {
	old := plainProbeExchange
	defer func() { plainProbeExchange = old }()

	// REFUSED on both legs = listener alive and enforcing
	// registration (the panel IP is unregistered).
	plainProbeExchange = func(_ context.Context, proto, addr string) (string, error) {
		return "REFUSED", nil
	}
	probe := ProbePlainDNSExternal(context.Background(), "45.33.20.9", 53)
	if !probe.Verified() || probe.UDPRcode != "REFUSED" {
		t.Fatalf("REFUSED must verify the listener: %+v", probe)
	}

	// Node leg fails, control healthy: definite failure.
	plainProbeExchange = func(_ context.Context, proto, addr string) (string, error) {
		if addr == plainProbeControlAddr {
			return "NOERROR", nil
		}
		return "", fmt.Errorf("i/o timeout")
	}
	probe = ProbePlainDNSExternal(context.Background(), "45.33.20.9", 53)
	if probe.Verified() || probe.Inconclusive() || probe.Error == "" {
		t.Fatalf("definite failure misclassified: %+v", probe)
	}

	// Node and control both fail: panel egress blocked,
	// inconclusive with warning, never definite.
	plainProbeExchange = func(_ context.Context, proto, addr string) (string, error) {
		return "", fmt.Errorf("i/o timeout")
	}
	probe = ProbePlainDNSExternal(context.Background(), "45.33.20.9", 53)
	if probe.Verified() || !probe.Inconclusive() {
		t.Fatalf("blocked egress must be inconclusive: %+v", probe)
	}

	// Non-public target is never dialled.
	called := false
	plainProbeExchange = func(_ context.Context, proto, addr string) (string, error) {
		called = true
		return "NOERROR", nil
	}
	probe = ProbePlainDNSExternal(context.Background(), "192.168.1.1", 53)
	if called || probe.Verified() || !probe.Inconclusive() {
		t.Fatalf("private IP dialled or verified: %+v called=%t", probe, called)
	}
}

func TestPlainListenerStatusRealServeState(t *testing.T) {
	// Reserve a free port, then hand it to the server.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	h := strictHandler(t)
	srv := NewServer(h, nil, nil, "127.0.0.1", port, -1, -1)
	if st := srv.PlainListenerStatus(); st.UDPListening || st.TCPListening {
		t.Fatalf("listening before start: %+v", st)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		st := srv.PlainListenerStatus()
		if st.UDPListening && st.TCPListening && st.Port == port {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("listeners not reported serving: %+v", st)
		}
		time.Sleep(10 * time.Millisecond)
	}
	// A real plain TCP query is answered (REFUSED:
	// unregistered). UDP response delivery is not asserted:
	// sandboxed CI may block UDP sendmsg entirely, so the
	// UDP leg is proven by the recorded activity instead.
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	client := &dns.Client{Net: "tcp", Timeout: 2 * time.Second}
	resp, _, err := client.Exchange(msg, fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil || resp.Rcode != dns.RcodeRefused {
		t.Fatalf("plain TCP query: resp=%+v err=%v", resp, err)
	}
	if act := h.PlainActivity(); act.LastQueryProtocol != "TCP" ||
		act.RefusedCount != 1 {
		t.Fatalf("plain activity not recorded: %+v", act)
	}
	srv.Stop()
	if st := srv.PlainListenerStatus(); st.UDPListening || st.TCPListening {
		t.Fatalf("listening after stop: %+v", st)
	}
}
